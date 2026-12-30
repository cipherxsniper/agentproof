// node tools/vectors_browser.js test-vectors <page.html>   Runs the page's own verifyChain() on every log vector. Exits 1 on any disagreement.
const fs=require("fs"),d=process.argv[2];
const html=fs.readFileSync(process.argv[3],"utf8");
const core=html.slice(html.indexOf("// CORE-START"),html.indexOf("// CORE-END"));
const {verifyChain}=new Function(core+";return {verifyChain}")();
const S=globalThis.crypto.subtle;
const ed=async(p,s,m)=>{const k=await S.importKey("raw",p,{name:"Ed25519"},false,["verify"]);return S.verify({name:"Ed25519"},k,s,m)};
(async()=>{let bad=[],n=0;for(const v of JSON.parse(fs.readFileSync(d+"/manifest.json")).vectors){if(v.check!=="log")continue;n++;let r;
 try{r=(await verifyChain(fs.readFileSync(d+"/"+v.file,"utf8"),v.pubkey,S,ed))}catch(e){r={ok:false,message:"threw: "+e.message}}
 if(r.ok!==v.valid)bad.push(`  ${v.valid?"REJECTS a valid log ":"ACCEPTS a bad log   "} ${v.file}  ${r.message.slice(0,70)}`)}
 console.log(`browser /verify-model/: ${n-bad.length} of ${n} agree`);console.log(bad.join("\n"));process.exit(bad.length?1:0)})();
