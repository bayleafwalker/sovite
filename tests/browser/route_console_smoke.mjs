// Run with Node and Playwright installed; override their local paths via
// PLAYWRIGHT_MODULE, SOVITE_PYTHON and SOVITE_CHROMIUM. Fixture has no live provider.
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {readFile} from "node:fs/promises";
import {createRequire} from "node:module";
import {fileURLToPath} from "node:url";
import {dirname, resolve} from "node:path";

const require=createRequire(import.meta.url);
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||"playwright");
const root=resolve(dirname(fileURLToPath(import.meta.url)),"../..");
const fixture=spawn(process.env.SOVITE_PYTHON||"python",[resolve(root,"tests/browser/route_console_fixture.py")],
  {cwd:root,env:{...process.env,PYTHONPATH:root},stdio:["ignore","pipe","inherit"]});
const token="synthetic-operator-route-smoke-000000";
let browser;
async function fixtureOrigin(){
  let output="";
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(new Error("Fixture startup timed out")),15000);
    fixture.stdout.on("data",data=>{output+=data;const match=output.match(/ORIGIN=(http:\/\/127\.0\.0\.1:\d+)/);if(match){clearTimeout(timer);resolve(match[1]);}});
    fixture.on("exit",code=>{clearTimeout(timer);reject(new Error(`Fixture exited ${code}`));});
    fixture.on("error",error=>{clearTimeout(timer);reject(error);});
  });
}
async function waitReady(origin){
  for(let n=0;n<50;n++){
    try{if((await fetch(origin+"/")).ok)return;}catch(_){}
    await new Promise(resolve=>setTimeout(resolve,100));
  }
  throw new Error("Fixture did not bind the console");
}
const time=delta=>new Date(Date.now()+delta*1000).toISOString().slice(0,19);
try{
  const origin=await fixtureOrigin();await waitReady(origin);
  browser=await chromium.launch({executablePath:process.env.SOVITE_CHROMIUM||undefined,headless:true});
  const context=await browser.newContext({viewport:{width:1440,height:1000},timezoneId:"UTC"});
  const page=await context.newPage();
  const errors=[];page.on("pageerror",error=>errors.push(error.message));
  await page.route("**/api/operator-recipes",async route=>{
    const response=await route.fetch(),json=await response.json();
    json.items[0].schedule={at:"09:30",timezone:"Europe/Helsinki"};
    json.items[0].schedule_error="schedule_timezone_unavailable";
    json.unauthenticated_refusals={invalid_signature:27,oversized:3};
    await route.fulfill({response,json});
  });
  await page.goto(origin+"/#routes");
  await page.getByLabel("Operator token",{exact:true}).fill(token);
  await page.getByRole("button",{name:"Sign in to platform"}).click();
  await page.getByRole("heading",{name:"Routes",exact:true}).waitFor();
  const emptyDraft=await page.locator("#route-policy-json").inputValue();
  await page.getByText("Provider preference",{exact:true}).click();
  await page.getByRole("button",{name:"Use preferred order",exact:true}).click();
  let preferred=JSON.parse(await page.locator("#route-policy-json").inputValue());
  assert.deepEqual(preferred.routes.map(route=>route.id),["claude","codex","opencode","raw-api","private-inference"]);
  assert.equal(preferred.routes[3].model_boundary,"public");assert.equal(preferred.routes[4].model_boundary,"private");
  await page.locator("#route-policy-json").fill(emptyDraft);
  await page.selectOption("#route-provider-selection","latest_qualified");
  await page.locator("#route-provider-family").fill("example-sonnet-family");
  await page.getByRole("button",{name:"Add provider route",exact:true}).click();
  preferred=JSON.parse(await page.locator("#route-policy-json").inputValue());
  assert.deepEqual(preferred.routes[0],{id:"claude",selector:{},selection:"latest_qualified",native_harness_kind:"native-claude",model_family:"example-sonnet-family"});
  await page.locator("#route-policy-json").fill(emptyDraft);
  await page.getByText("Provider preference",{exact:true}).click();
  const add=page.getByRole("button",{name:"Add route",exact:true});
  await page.selectOption("#route-add-grant","change-assessment");await add.click();
  await page.selectOption("#route-add-grant","incident-forensics");await add.click();
  const draft=async()=>JSON.parse(await page.locator("#route-policy-json").inputValue());
  assert.deepEqual((await draft()).routes.map(route=>route.grant_ids[0]),["change-assessment","incident-forensics"]);
  async function preview(){
    const response=page.waitForResponse(r=>r.url().endsWith("/api/route-policy/preview"));
    await page.getByRole("button",{name:"Preview routes",exact:true}).click();
    return response;
  }
  let response=await preview();assert.equal(response.status(),200);
  let result=await response.json();
  assert.equal(result.input_class,"C3");assert.equal(result.candidates.length,1);
  await page.locator("#route-preview-result").getByText("class_denied",{exact:true}).waitFor();
  await page.selectOption("#route-input-class","C2");
  response=await preview();result=await response.json();assert.equal(result.input_class,"C2");
  assert.deepEqual(result.candidates.map(item=>item.grant_id),["change-assessment","incident-forensics"]);
  await page.getByText("Preview results",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Move route 2 up"}).click();
  response=await preview();result=await response.json();
  assert.deepEqual(result.candidates.map(item=>item.grant_id),["incident-forensics","change-assessment"]);
  await page.locator("#route-preview-result").getByText("synthetic-assessment-v1",{exact:true}).first().waitFor();
  await page.getByText("Priority window",{exact:true}).click();
  await page.selectOption("#route-window-route","1");
  await page.locator("#route-window-priority").fill("-8");
  await page.locator("#route-window-start").fill(time(-90));await page.locator("#route-window-end").fill(time(90));
  await page.getByRole("button",{name:"Apply window",exact:true}).click();
  // Wait for the owner's snapshot, then inspect applied effective priority.
  response=await preview();result=await response.json();assert.equal(result.candidates[0].grant_id,"change-assessment");assert.equal(result.candidates[0].priority,-8);
  await page.getByText(/Active at preview/).waitFor();
  await page.getByText("Priority window",{exact:true}).click();
  await page.locator("#route-window-start").fill(time(-180));await page.locator("#route-window-end").fill(time(-60));
  await page.getByRole("button",{name:"Apply window",exact:true}).click();
  response=await preview();result=await response.json();assert.equal(result.candidates[0].grant_id,"incident-forensics");
  await page.getByText(/Expired at preview/).waitFor();
  await page.getByText("Model trial",{exact:true}).click();
  await page.selectOption("#route-trial-route","1");
  await page.getByLabel("Trial ID",{exact:true}).fill("model-trial-a");
  await page.getByLabel("Trial allocation (%)",{exact:true}).fill("50");
  await page.getByLabel("Trial starts",{exact:true}).fill(time(-90));
  await page.getByLabel("Trial ends",{exact:true}).fill(time(90));
  await page.getByRole("button",{name:"Apply trial",exact:true}).click();
  response=await preview();result=await response.json();
  assert.equal(result.candidates.find(candidate=>candidate.grant_id==="change-assessment").trial_eligibility,"conditional_occurrence_required");
  await page.getByText(/Conditional trial eligibility/).waitFor();
  await page.getByText("Model trial",{exact:true}).click();
  await page.getByRole("button",{name:"Clear trial",exact:true}).click();
  assert.equal((await draft()).routes[1].trial,undefined);
  // Enter a real fixture observation including an XSS probe as literal text.
  await page.getByText("Submit an observation in the draft",{exact:true}).click();
  await page.selectOption("#route-observation-grant","incident-forensics");
  await page.locator("#route-observation-source").fill('fixture <img src=x onerror="window.xssProbe=1">');
  await page.locator("#route-observed-at").fill(time(-10));await page.locator("#route-expires-at").fill(time(600));
  await page.selectOption("#route-availability","available");await page.selectOption("#route-entitlement","entitled");
  await page.locator("#route-billing").fill("fixture allowance");await page.selectOption("#route-fitness","qualified");
  await page.locator("#route-fitness-source").fill("fixture independent check");
  await page.locator('[name="offer_percent"]').fill("50");
  await page.locator('[name="offer_provenance"]').fill("public fixture offer page");
  await page.locator('[name="offer_billing_basis"]').fill("eligible API unit cost");
  await page.locator('[name="offer_observed_at"]').fill(time(-10));await page.locator('[name="offer_expires_at"]').fill(time(600));
  await page.getByRole("button",{name:"Insert observation",exact:true}).click();
  response=await preview();result=await response.json();
  const observed=result.candidates.find(candidate=>candidate.grant_id==="incident-forensics").observation;
  assert.equal(observed.source,"operator_supplied");assert.equal(observed.model_fitness.state,"qualified");
  assert.equal(observed.offer.reduction_percent,50);assert.equal(observed.offer.billing_basis,"eligible API unit cost");
  await page.locator("#route-preview-result").getByText(/Offer observation: 50% unit-cost reduction/).waitFor();
  await page.locator("#route-preview-result").getByText(/Source: fixture <img/).waitFor();
  assert.equal(await page.locator("#route-preview-result img").count(),0);assert.equal(await page.evaluate(()=>window.xssProbe),undefined);
  assert.equal(result.provider_readiness,"not_probed");
  assert.equal((await (await context.request.get(origin+"/api/jobs")).json()).items.length,0);
  if(process.env.SOVITE_ROUTE_SCREENSHOT){await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:process.env.SOVITE_ROUTE_SCREENSHOT,fullPage:true});}
  const saved=await page.locator("#route-policy-json").inputValue();
  const [download]=await Promise.all([page.waitForEvent("download"),page.getByRole("button",{name:"Download JSON"}).click()]);
  assert.equal(download.suggestedFilename(),"sovite-route-policy.json");
  await page.getByRole("button",{name:"Refresh platform state"}).click();
  await page.getByRole("button",{name:"Refresh platform state"}).waitFor();
  assert.equal(await page.locator("#route-policy-json").inputValue(),saved);
  assert.equal(await page.locator("#route-input-class").inputValue(),"C2");
  // Named preferences persist routes only. Exact saved preview carries a separately supplied observation.
  await page.locator("#stored-route-id").fill("fixture-routing");
  async function savePreferences(){
    const pending=page.waitForResponse(r=>r.request().method()==="PUT"&&r.url().endsWith("/api/route-policies/fixture-routing"));
    await page.getByRole("button",{name:"Save preferences",exact:true}).click();return pending;
  }
  let savedResponse=await savePreferences();assert.equal(savedResponse.status(),200);
  const firstStored=await savedResponse.json();assert.equal(firstStored.revision_number,1);
  assert.equal(firstStored.policy.observations,undefined);
  await page.getByText("Saved fixture-routing revision 1.",{exact:true}).waitFor();
  const [preferencesDownload]=await Promise.all([page.waitForEvent("download"),page.getByRole("button",{name:"Download preferences",exact:true}).click()]);
  assert.equal(preferencesDownload.suggestedFilename(),"sovite-route-preferences.json");
  assert.equal(JSON.parse(await readFile(await preferencesDownload.path(),"utf8")).observations,undefined);
  let savedPreview=page.waitForResponse(r=>r.url().endsWith("/api/route-policies/fixture-routing/preview"));
  await page.getByRole("button",{name:"Preview saved revision",exact:true}).click();
  response=await savedPreview;assert.equal(response.status(),200);result=await response.json();
  assert.equal(result.saved_policy.revision,firstStored.revision);
  assert.equal(result.candidates[0].observation.model_fitness.state,"qualified");
  await page.locator("#route-preview-result").getByText(/Saved fixture-routing/).waitFor();
  if(process.env.SOVITE_ROUTE_SCREENSHOT){await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:process.env.SOVITE_ROUTE_SCREENSHOT,fullPage:true});}
  await page.getByRole("button",{name:"Move route 2 up"}).click();
  savedResponse=await savePreferences();assert.equal(savedResponse.status(),200);
  const secondStored=await savedResponse.json();assert.equal(secondStored.parent_revision,firstStored.revision);
  await page.getByText("Saved fixture-routing revision 2.",{exact:true}).waitFor();
  await page.selectOption("#stored-route-revision",firstStored.revision);
  const historyResponse=page.waitForResponse(r=>decodeURIComponent(r.url()).endsWith(`/api/route-policies/fixture-routing/revisions/${firstStored.revision}`));
  await page.getByRole("button",{name:"Load revision",exact:true}).click();assert.equal((await historyResponse).status(),200);
  await page.getByText("Historical revision",{exact:true}).waitFor();
  assert.deepEqual((await draft()).routes,firstStored.policy.routes);
  assert.equal((await draft()).observations.length,1);
  savedPreview=page.waitForResponse(r=>r.url().endsWith("/api/route-policies/fixture-routing/preview"));
  await page.getByRole("button",{name:"Preview saved revision",exact:true}).click();
  result=await (await savedPreview).json();assert.equal(result.saved_policy.revision,firstStored.revision);
  const staleDraft=await draft();staleDraft.routes.push({id:"stale-edit",grant_ids:["incident-forensics"],selection:"specific"});
  await page.locator("#route-policy-json").fill(JSON.stringify(staleDraft));
  savedResponse=await savePreferences();assert.equal(savedResponse.status(),409);
  await page.locator("#stored-route-policies").getByRole("alert").waitFor();
  // Page reload clears the transient observations, but the current saved policy remains loadable.
  await page.reload();await page.getByRole("heading",{name:"Routes",exact:true}).waitFor();
  await page.locator("#stored-route-id").fill("fixture-routing");
  const currentResponse=page.waitForResponse(r=>r.request().method()==="GET"&&r.url().endsWith("/api/route-policies/fixture-routing"));
  await page.getByRole("button",{name:"Load current",exact:true}).click();
  assert.equal((await (await currentResponse).json()).revision,secondStored.revision);
  await page.getByText("Loaded fixture-routing revision 2.",{exact:true}).waitFor();
  assert.deepEqual((await draft()).routes,secondStored.policy.routes);assert.deepEqual((await draft()).observations,[]);
  await page.selectOption("#route-input-class","C2");
  await page.locator("#route-policy-json").fill(saved);
  assert.equal((await (await context.request.get(origin+"/api/jobs")).json()).items.length,0);
  const unavailable=JSON.parse(saved);unavailable.observations[0].availability="unavailable";
  await page.locator("#route-policy-json").fill(JSON.stringify(unavailable));
  response=await preview();assert.equal(response.status(),200);
  assert.equal((await response.json()).exclusions[0].reason,"unavailable");
  await page.locator("#route-preview-result").getByText("unavailable",{exact:true}).waitFor();
  // Backend receives raw duplicate keys and rejects them. Browser never silently canonicalizes the input.
  await page.locator("#route-policy-json").fill('{"schema_version":"sovite.route-policy/v1","routes":[],"routes":[{"id":"dup","grant_ids":["incident-forensics"],"selection":"specific"}],"observations":[]}');
  response=await preview();assert.equal(response.status(),422);
  await page.locator("#route-preview-result").getByRole("alert").waitFor();
  const absent={schema_version:"sovite.route-policy/v1",routes:[{id:"missing",grant_ids:["missing-fixture"],selection:"specific"}]};
  await page.locator("#route-policy-file").setInputFiles({name:"route.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(absent))});
  await page.waitForFunction(()=>JSON.parse(document.querySelector("#route-policy-json").value).routes[0].id==="missing");
  response=await preview();assert.equal(response.status(),200);
  assert.equal((await response.json()).zero_candidates,true);
  await page.getByText("No eligible candidates",{exact:true}).waitFor();
  await page.locator("#route-preview-result").getByText("grant_not_installed",{exact:true}).waitFor();
  await page.route("**/api/route-policy/preview",route=>route.fulfill({status:503,contentType:"application/json",body:JSON.stringify({detail:{code:"unavailable",message:"Fixture control plane unavailable"}})}));
  response=await preview();assert.equal(response.status(),503);
  await page.locator("#route-preview-result").getByRole("alert").waitFor();
  assert.equal(await page.locator("#route-preview-result").getByRole("alert").textContent(),"Fixture control plane unavailable");
  await page.unroute("**/api/route-policy/preview");
  await page.getByRole("link",{name:"Recipes",exact:true}).first().click();
  await page.getByRole("heading",{name:"Recipes",exact:true}).waitFor();
  await page.getByRole("link",{name:"Preview route policy",exact:true}).waitFor();
  await page.getByText("Schedule Timezone Unavailable",{exact:true}).waitFor();
  await page.getByText(/Unauthenticated event refusals.*Invalid Signature 27.*Oversized 3/).waitFor();
  await page.unroute("**/api/operator-recipes");
  await page.getByRole("button",{name:"Draft recipe",exact:true}).click();
  await page.getByRole("heading",{name:"Draft a recipe"}).waitFor();
  await page.locator("#draft-recipe-id").fill("browser-draft");await page.locator("#draft-recipe-name").fill("Browser fixture draft");
  await page.selectOption("#draft-recipe-grant","change-assessment");await page.selectOption("#draft-recipe-class","C2");
  await page.locator("#draft-recipe-target").fill("fixture");await page.locator("#draft-recipe-task").fill("Inspect frozen synthetic input.");
  assert.equal(await page.locator("#draft-recipe-enrollment").inputValue(),"sha256:"+"b".repeat(64));
  await page.locator("#draft-recipe-schedule").fill("09:30");await page.locator('input[name="event_enabled"]').check();
  const draftResponse=page.waitForResponse(r=>r.url().endsWith("/api/operator-recipes/validate"));
  await page.getByRole("button",{name:"Validate draft",exact:true}).click();
  response=await draftResponse;assert.equal(response.status(),200);
  assert.equal((await response.json()).preview_only,true);
  await page.getByRole("heading",{name:"Validated recipe draft"}).waitFor();
  const [recipeDownload]=await Promise.all([page.waitForEvent("download"),page.getByRole("button",{name:"Download recipe JSON"}).click()]);
  const recipeFragment=JSON.parse(await readFile(await recipeDownload.path(),"utf8"));
  assert.equal(recipeFragment.operator_recipes[0].id,"browser-draft");
  assert.equal(recipeFragment.operator_recipes[0].schedule_utc,"09:30");
  assert.equal((await (await context.request.get(origin+"/api/operator-recipes")).json()).items.length,1);
  assert.equal((await (await context.request.get(origin+"/api/jobs")).json()).items.length,0);
  await page.getByRole("button",{name:"Close dialog"}).click();
  const occurrence=page.waitForResponse(r=>r.url().endsWith("/api/operator-recipes/fixture-review/occurrences"));
  await page.getByRole("button",{name:"Run now",exact:true}).click();assert.equal((await occurrence).status(),201);
  await page.getByRole("dialog").waitFor();await page.getByRole("button",{name:"Close dialog"}).click();
  await page.getByRole("button",{name:"Pause",exact:true}).click();
  await page.locator("#recipe-reason").fill("Fixture pause");await page.getByRole("button",{name:"Pause recipe",exact:true}).click();
  await page.getByRole("button",{name:"Resume",exact:true}).waitFor();
  assert(await page.getByRole("button",{name:"Run now",exact:true}).isDisabled());
  assert.equal((await (await context.request.get(origin+"/api/jobs")).json()).items.length,1);
  // A narrow viewport keeps the editor within the visible page width.
  await page.setViewportSize({width:390,height:844});await page.goto(origin+"/#routes");
  await page.getByRole("heading",{name:"Routes",exact:true}).waitFor();
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1));
  assert.equal(await page.evaluate(()=>localStorage.length),0);
  assert.deepEqual(errors,[]);
  console.log("Routes/Recipes real-browser smoke passed (synthetic private fixture).");
} finally {
  await browser?.close();fixture.kill("SIGTERM");
}
