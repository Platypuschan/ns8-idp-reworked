const {test}=require('node:test');const assert=require('node:assert/strict');const fs=require('node:fs');const path=require('node:path');const os=require('node:os');const {spawnSync}=require('node:child_process');
test('standalone production build recipe carries legacy OpenSSL flag without losing caller flags',()=>{
 const dir=fs.mkdtempSync(path.join(process.env.TMPDIR||os.tmpdir(),'idp-build-recipe-'));try{
 fs.writeFileSync(path.join(dir,'node'),'#!/bin/sh\ncase "$1" in -p) printf "4.18.1";; *) printf "node fixture\\n";; esac\n',{mode:0o700});
 fs.writeFileSync(path.join(dir,'npm'),'#!/bin/sh\nprintf "%s\\n" "$NODE_OPTIONS" >> "$RECIPE_LOG"\n',{mode:0o700});
 const log=path.join(dir,'flags');const result=spawnSync('sh',['./build.sh'],{cwd:path.resolve(__dirname,'..'),encoding:'utf8',env:{...process.env,PATH:dir+':'+process.env.PATH,NODE_OPTIONS:'--trace-warnings',RECIPE_LOG:log}});assert.equal(result.status,0,result.stderr);const flags=fs.readFileSync(log,'utf8').trim().split('\n');assert.equal(flags.length,3);for(const line of flags){assert.match(line,/--openssl-legacy-provider/);assert.match(line,/--trace-warnings/);}
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
