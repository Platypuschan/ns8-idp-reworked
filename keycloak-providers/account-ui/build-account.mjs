// Build the actual pinned upstream account console; do not bundle a second context.
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync, readFileSync, cpSync, mkdirSync, rmSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
const here = dirname(fileURLToPath(import.meta.url));
const output = resolve(process.argv[2] ?? "account-theme");
const work = mkdtempSync(join(tmpdir(), "ns8-account-build-"));
const version = "26.8.2";
const archive = Buffer.from(await (await fetch(`https://codeload.github.com/keycloak/keycloak/tar.gz/refs/tags/${version}`)).arrayBuffer());
if (createHash("sha256").update(archive).digest("hex") !== "686c4cf4d9cf5fe0b516fd5c7b8f74cdb980990ee5181e944560df4296e3037f") throw Error("Upstream archive integrity mismatch");
writeFileSync(join(work,"source.tgz"),archive);
execFileSync("tar",["-xzf",join(work,"source.tgz"),"-C",work,`keycloak-${version}/js`]);
const root = join(work,`keycloak-${version}/js`);
const app = join(root,"apps/account-ui");
mkdirSync(join(app,"src/ns8"));
cpSync(join(here,"ApplicationDevices.tsx"),join(app,"src/ns8/ApplicationDevices.tsx"));
const component = join(app,"src/content/ContentComponent.tsx");
let source = readFileSync(component,"utf8");
const old = 'import(/* @vite-ignore */ joinPath(environment.resourceUrl, modulePath))';
if (source.split(old).length !== 2) throw Error("Pinned ContentComponent integration point changed");
source = source.replace(old,'modulePath === "ns8-app-devices"\n        ? import("../ns8/ApplicationDevices")\n        : import(/* @vite-ignore */ joinPath(environment.resourceUrl, modulePath))');
writeFileSync(component,source);
const contentFile = join(app,"public/content.json");
const menu = JSON.parse(readFileSync(contentFile,"utf8"));
menu.push({ label:"ns8AppDevices", path:"content/ns8-app-devices", modulePath:"ns8-app-devices" });
writeFileSync(contentFile,JSON.stringify(menu,null,2));
const env = { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT:"1", HUSKY:"0" };
const pnpm = args => execFileSync("npm",["exec","--yes","--package","pnpm@11.1.1","--","pnpm",...args],{cwd:root,env,stdio:"inherit"});
pnpm(["--filter","@keycloak/keycloak-account-ui...","install","--frozen-lockfile","--ignore-scripts"]);
pnpm(["--filter","@keycloak/keycloak-account-ui","run","build"]);
mkdirSync(output,{recursive:true});
cpSync(join(app,"target/classes/theme/keycloak.v3/account/resources"),output,{recursive:true});
// Production needs neither source maps nor developer source disclosure.
function clean(dir) { for (const entry of readdirSync(dir,{withFileTypes:true})) { const path=join(dir,entry.name); if(entry.isDirectory())clean(path); else if(entry.name.endsWith('.map'))rmSync(path); } }
clean(output);
rmSync(work,{recursive:true,force:true});
