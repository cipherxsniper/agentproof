"""
Wrapping a function so that its record is honest, whatever kind of function it is.

`begin(args, kwargs)` is called before the function runs and returns an object with
`finish(result, stream)` and `fail(error, stream)`. Exactly one of the two is called, once the outcome is
really known: after the await, or when the generator ends. A coroutine nobody awaits never ran, so it
leaves no record.
"""
import functools
import inspect

from . import _format as F


class Stream:
    """Running digest of the items a generator produced."""

    def __init__(self):
        self.items, self._h = 0, F.hashlib.sha256()

    def add(self, item):
        b = F._tagged(item)
        self._h.update(len(b).to_bytes(8, "big") + b)
        self.items += 1

    def digest(self):
        return self._h.hexdigest()


def stream_value(items, returned=None):
    """What a record commits to for a generator that produced `items`, for use as a fixture or artifact."""
    s = Stream()
    for x in items:
        s.add(x)
    return {"stream_sha256": s.digest(), "return": returned}


def _is_async(fn, test):
    return test(fn) or test(getattr(fn, "__call__", None))


async def _await(call, start):
    try:
        out = await start()
    except BaseException as e:
        call.fail(e)
        raise
    call.finish(out)
    return out


def _generator(call, start):
    s = Stream()
    try:
        gen = start()
        item = next(gen)
        while True:
            s.add(item)
            try:
                sent = yield item
            except GeneratorExit:
                gen.close()
                call.finish(None, s, complete=False)
                raise
            except BaseException as e:
                item = gen.throw(e)
            else:
                item = gen.send(sent)
    except StopIteration as stop:
        call.finish(stop.value, s, complete=True)
        return stop.value
    except BaseException as e:
        call.fail(e, s)              # does nothing if finish() already recorded an early close
        raise


def _async_generator(start):
    """start(args, kwargs) -> (call, generator factory), run when iteration begins."""
    async def wrapper(*a, **k):
        call, make = start(a, k)
        s = Stream()
        try:
            gen = make()
            item = await gen.__anext__()
            while True:
                s.add(item)
                try:
                    sent = yield item
                except GeneratorExit:
                    await gen.aclose()
                    call.finish(None, s, complete=False)
                    raise
                except BaseException as e:
                    item = await gen.athrow(e)
                else:
                    item = await gen.asend(sent)
        except StopAsyncIteration:
            call.finish(None, s, complete=True)
        except BaseException as e:
            call.fail(e, s)
            raise
    return wrapper


def wrap(fn, begin):
    if _is_async(fn, inspect.iscoroutinefunction):
        async def wrapper(*a, **k):
            return await _await(begin(a, k), lambda: fn(*a, **k))
    elif _is_async(fn, inspect.isasyncgenfunction):
        wrapper = _async_generator(lambda a, k: (begin(a, k), lambda: fn(*a, **k)))
    elif _is_async(fn, inspect.isgeneratorfunction):
        def wrapper(*a, **k):
            return (yield from _generator(begin(a, k), lambda: fn(*a, **k)))
    else:
        def wrapper(*a, **k):
            call = begin(a, k)
            try:
                out = fn(*a, **k)
            except BaseException as e:
                call.fail(e)
                raise
            # An ordinary function can still hand back work that has not happened yet.
            if inspect.isawaitable(out):
                return _await(call, lambda: out)
            if inspect.isasyncgen(out):
                return _async_generator(lambda a, k: (call, lambda: out))()
            if inspect.isgenerator(out):
                return _generator(call, lambda: out)
            call.finish(out)
            return out
    return functools.wraps(fn)(wrapper)
