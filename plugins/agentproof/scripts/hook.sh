# Sourced by the hook command: finds a Python 3.9+ once, remembers it, and hands over.
# The fast path starts no extra process. Nothing is installed.
_ap_home="${CLAUDE_PLUGIN_OPTION_HOME:-$HOME/.agentproof/claude-code}"
case "$_ap_home" in "~/"*) _ap_home="$HOME/${_ap_home#??}" ;; esac
_ap_py=
[ -r "$_ap_home/python" ] && IFS= read -r _ap_py < "$_ap_home/python"
if [ -z "$_ap_py" ] || [ ! -x "$_ap_py" ]; then
  _ap_py=
  for _ap_try in "$AGENTPROOF_PYTHON" python3 python python3.13 python3.12 python3.11 python3.10 python3.9; do
    [ -n "$_ap_try" ] || continue
    # The Microsoft Store placeholder is called python3 too; it fails this test and is skipped.
    _ap_py=$("$_ap_try" -I -S -c 'import sys
if sys.version_info >= (3, 9): sys.stdout.buffer.write(sys.executable.encode())' 2>/dev/null) && [ -n "$_ap_py" ] && break
    _ap_py=
  done
  if [ -n "$_ap_py" ]; then
    mkdir -p "$_ap_home" 2>/dev/null && printf '%s\n' "$_ap_py" > "$_ap_home/python.$$" && mv -f "$_ap_home/python.$$" "$_ap_home/python"
  fi
fi
if [ -n "$_ap_py" ]; then
  exec "$_ap_py" -I -S "$CLAUDE_PLUGIN_ROOT/scripts/agentproof_session.py" hook
fi
case "$CLAUDE_PLUGIN_OPTION_STRICT" in
  true|1) echo "AgentProof strict mode: no Python 3.9+ found, so this cannot be signed." >&2; exit 2 ;;
esac
mkdir -p "$_ap_home" 2>/dev/null
[ -e "$_ap_home/unsigned.log" ] || echo '{"systemMessage": "AgentProof: NOT SIGNING. No Python 3.9 or newer was found, so nothing in this session is being recorded."}'
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) no Python found; event not signed" >> "$_ap_home/unsigned.log"
exit 0
