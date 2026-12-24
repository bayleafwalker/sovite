// Real local API and Chromium; the supervisor and protected owner are synthetic.
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {createRequire} from "node:module";
import {fileURLToPath} from "node:url";
import {dirname, resolve} from "node:path";

const require=createRequire(import.meta.url);
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||"playwright");
const root=resolve(dirname(fileURLToPath(import.meta.url)),"../..");
const token="synthetic-operator-session-browser-000000";
const checksum="sha256:"+"c".repeat(64);
const fixtureScript=resolve(root,"tests/browser/session_console_fixture.py");
const fixtures=[];
let browser;
async function startFixture(flags=[]){
  const fixture=spawn(process.env.SOVITE_PYTHON||"python",[fixtureScript,...flags],{cwd:root,env:{...process.env,PYTHONPATH:`${root}:${root}/tests`},stdio:["ignore","pipe","inherit"]});
  fixtures.push(fixture);
  const origin=await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(new Error("Fixture startup timed out")),15000);
    let output="";
    fixture.stdout.on("data",data=>{output+=data;const match=output.match(/ORIGIN=(http:\/\/127\.0\.0\.1:\d+)/);if(match){clearTimeout(timer);resolve(match[1]);}});
    fixture.on("exit",code=>{clearTimeout(timer);reject(new Error(`Fixture exited ${code}`));});
    fixture.on("error",error=>{clearTimeout(timer);reject(error);});
  });
  for(let n=0;n<50;n++){
    try{if((await fetch(origin+"/")).ok)return origin;}catch(_){}
    await new Promise(resolve=>setTimeout(resolve,100));
  }
  throw new Error("Fixture did not bind the console");
}
async function signIn(page,origin){
  await page.goto(origin+"/#sessions");
  await page.getByLabel("Operator token",{exact:true}).fill(token);
  await page.getByRole("button",{name:"Sign in to platform"}).click();
  await page.getByRole("heading",{name:"Sessions",exact:true}).first().waitFor();
}
try{
  browser=await chromium.launch({executablePath:process.env.SOVITE_CHROMIUM||undefined,headless:true,args:["--no-sandbox"]});
  const context=await browser.newContext({viewport:{width:1440,height:1000}});
  const page=await context.newPage();
  const errors=[];page.on("pageerror",error=>errors.push(error.message));
  const origin=await startFixture();await signIn(page,origin);
  await page.getByLabel("Started task attempt").locator("option").nth(1).waitFor({state:"attached"});
  await page.getByLabel("Started task attempt").selectOption({index:1});
  await page.getByLabel("Enrolled target ID").fill("target-a");
  await page.getByLabel("Enrollment revision").fill("sha256:"+"b".repeat(64));
  await page.getByRole("button",{name:"Open session",exact:true}).click();
  await page.getByRole("button",{name:"Attach",exact:true}).waitFor();
  await page.getByRole("button",{name:"Attach",exact:true}).click();
  await page.getByText("Supervisor outcome is unknown.",{exact:false}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Close",exact:true}).count(),0);
  await page.setViewportSize({width:390,height:844});
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),"mobile pending state overflow");
  await page.setViewportSize({width:1440,height:1000});
  await page.getByRole("button",{name:"Reconcile operation",exact:true}).click();
  await page.getByRole("heading",{name:"Submit protected turn"}).waitFor();
  await page.getByLabel("Input receipt ID").fill("input-a");
  await page.getByLabel("Content SHA-256").fill(checksum);
  await page.getByRole("button",{name:"Send turn",exact:true}).click();
  await page.getByText(/turn_[a-f0-9]{32}/).waitFor();
  await page.getByRole("button",{name:"Suspend",exact:true}).click();
  await page.getByText("checkpoint-a",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Resume",exact:true}).click();
  await page.getByRole("button",{name:"Suspend",exact:true}).waitFor();
  await page.getByRole("button",{name:"Refresh status",exact:true}).click();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByText("Closed",{exact:true}).first().waitFor();
  assert.equal(await page.getByRole("button",{name:"Send turn",exact:true}).count(),0);
  assert.ok(!(await page.locator("body").innerText()).includes("native-private-handle"));
  assert.ok(!(await page.locator("body").innerText()).includes("synthetic private job input"));
  await page.reload();
  await page.getByText("Closed",{exact:true}).first().waitFor();
  await page.setViewportSize({width:390,height:844});
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),"mobile page overflow");
  assert.equal(await page.evaluate(()=>localStorage.length),0);
  assert.deepEqual(errors,[]);
  await context.close();
  const directOrigin=await startFixture(["--direct-c0"]);
  const direct=await browser.newPage({viewport:{width:1440,height:1000}});
  const directErrors=[];direct.on("pageerror",error=>directErrors.push(error.message));
  await signIn(direct,directOrigin);
  await direct.getByRole("button",{name:"Start synthetic C0 session",exact:true}).click();
  await direct.getByRole("button",{name:"Attach",exact:true}).click();
  await direct.getByRole("button",{name:"Send synthetic C0 turn",exact:true}).waitFor();
  await direct.reload();
  await direct.getByRole("button",{name:"Resume C0 occurrence",exact:true}).waitFor();
  await direct.getByRole("button",{name:"Send synthetic C0 turn",exact:true}).click();
  await direct.getByText(/turn_[a-f0-9]{32}/).waitFor();
  await direct.getByText(/Input receipt kr_[a-f0-9]{64}/).waitFor();
  assert.equal(await direct.getByLabel("Input receipt ID").count(),0);
  assert.equal(await direct.getByLabel("Started task attempt").count(),0);
  assert.ok(!(await direct.locator("body").innerText()).includes("Synthetic protected input for C0 lifecycle qualification"));
  await direct.getByRole("button",{name:"Close",exact:true}).click();
  await direct.getByText("Closed",{exact:true}).first().waitFor();
  await direct.setViewportSize({width:390,height:844});
  assert.ok(await direct.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),"direct C0 mobile page overflow");
  assert.deepEqual(directErrors,[]);
  const unavailableOrigin=await startFixture(["--unavailable"]);
  const unavailable=await browser.newPage();
  await signIn(unavailable,unavailableOrigin);
  await unavailable.getByText("Qualified private supervisor and owner scope are unavailable.",{exact:true}).waitFor();
  assert.equal(await unavailable.getByRole("button",{name:"Open session",exact:true}).count(),0);
  console.log("Sessions browser smoke passed: exact protected lifecycle, same-operation reconciliation, reload, direct C0 admission/receipt turn/close, unavailable default and mobile layout.");
}finally{
  await browser?.close();
  for(const fixture of fixtures)fixture.kill("SIGTERM");
}
