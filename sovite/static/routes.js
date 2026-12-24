/* Route policy preview. The JSON draft lives in the current operator session. */
"use strict";

const ROUTE_POLICY_VERSION = "sovite.route-policy/v1";
const ROUTE_DRAFT_MAX_BYTES = 65536;

function freshRoutePolicyDraft() {
  return {text:JSON.stringify({schema_version:ROUTE_POLICY_VERSION,routes:[],observations:[]},null,2),
    inputClass:"",revision:0,result:null,error:null,busy:false};
}
function readRoutePolicy(text) {
  if (new TextEncoder().encode(text).length > ROUTE_DRAFT_MAX_BYTES) throw new Error("Policy draft exceeds 64 KiB.");
  let value;
  try {value=JSON.parse(text);} catch (_) {throw new Error("Enter a valid JSON policy document.");}
  if (!value || typeof value!=="object" || Array.isArray(value) || value.schema_version!==ROUTE_POLICY_VERSION ||
      !Array.isArray(value.routes) || !Array.isArray(value.observations)) {
    throw new Error("Use a sovite.route-policy/v1 document with routes and observations arrays.");
  }
  return value;
}
function parsedRoutePolicy() {
  try {return readRoutePolicy(state.routePolicy.text);} catch (_) {return null;}
}
function routePolicyAvailable() {
  return state.online && !state.errors.catalog && !state.errors.grants && !!state.overview?.generation
    && state.data.catalog?.generation===state.overview.generation;
}
function grantChoices() {
  return grantItems().map(grant=>`<option value="${esc(grant.id)}">${esc(rowLabel(grant))} (${esc(grant.id)})</option>`).join("");
}
function routeClassChoices() {
  const selected=state.routePolicy.inputClass, classes=catalogItems("data_classes");
  return '<option value="">Default: highest installed class</option>'+
    (selected&&!classes.some(item=>item.id===selected)?`<option value="${esc(selected)}" selected>${esc(selected)} (not in catalog)</option>`:"")+
    classes.map(item=>`<option value="${esc(item.id)}"${selected===item.id?" selected":""}>${esc(item.id)} · ${esc(item.name||`rank ${item.rank}`)}</option>`).join("");
}
function routeSummary(route) {
  if (!route || typeof route!=="object" || Array.isArray(route)) return "Invalid route entry";
  const grants=Array.isArray(route.grant_ids)?route.grant_ids.map(textValue).join(", "):"";
  const selector=route.selector && typeof route.selector==="object" ? textValue(route.selector):"";
  return [grants,selector].filter(Boolean).join(" · ") || "No grant selection";
}
function routeWindowText(route,result) {
  const window=route?.priority_override;
  if (!window) return "";
  if (!Number.isFinite(window.starts_at)||!Number.isFinite(window.ends_at)||!Number.isInteger(window.priority)) return "Invalid priority window";
  const phase=!result?"Pending preview":result.evaluated_at<window.starts_at?"Not active":result.evaluated_at>=window.ends_at?"Expired at preview":"Active at preview";
  return `Priority ${window.priority} · ${phase} · ${fullTime(window.starts_at)} – ${fullTime(window.ends_at)}`;
}
function routeOrderList() {
  const policy=parsedRoutePolicy(),result=state.routePolicy.result;
  if (!policy) return empty("Order is unavailable","Finish editing valid JSON to use the order controls.","routes","",true);
  if (!policy.routes.length) return empty("No routes yet","Choose an installed grant or load a policy document.","routes","",true);
  return `<ol class="route-order" aria-label="Declared route preference">${policy.routes.map((route,index)=>
    `<li><span class="route-number">${index+1}</span><div class="route-order-text"><strong class="break">${esc(route?.id||"Unnamed route")}</strong><div class="row-subtitle break">${esc(routeSummary(route))}</div><div class="row-subtitle">${esc(titleCase(route?.selection||"Unknown selection"))}</div>${route?.priority_override?`<div class="route-window break">${esc(routeWindowText(route,result))}</div>`:""}</div><div class="route-order-actions"><button type="button" class="icon-button" data-action="route-up" data-index="${index}" aria-label="Move route ${index+1} up"${index===0?" disabled":""}>${icon("up",16)}</button><button type="button" class="icon-button" data-action="route-down" data-index="${index}" aria-label="Move route ${index+1} down"${index===policy.routes.length-1?" disabled":""}>${icon("down",16)}</button><button type="button" class="icon-button" data-action="route-remove" data-index="${index}" aria-label="Remove route ${index+1}">${icon("close",16)}</button></div></li>`).join("")}</ol>`;
}
function routeDraftStatus() {
  const draft=state.routePolicy;
  try {const policy=readRoutePolicy(draft.text);return `${numbered(policy.routes.length,"route")} · ${numbered(policy.observations.length,"observation")}`;}
  catch(error){return error.message;}
}
function routeWindowChoices() {
  return (parsedRoutePolicy()?.routes||[]).map((route,index)=>`<option value="${index}">${index+1}. ${esc(route?.id||"Unnamed route")}</option>`).join("");
}
function routeAvailabilityNote() {
  if (!routePolicyAvailable()) return `<div class="boundary-note warning">${icon("warning",16)}<span>Current grants or catalog unavailable. Your draft is retained. Refresh before previewing.</span></div>`;
  return `<p class="muted route-generation">Current generation ${generationCode(state.overview.generation,true)}</p>`;
}
function candidateObservation(candidate) {
  const observation=candidate.observation;
  if (!observation) return `<div class="row-subtitle">No submitted observation</div>${pill("stale","Unknown")}`;
  const fitness=observation.model_fitness||{};
  return `<div class="row-subtitle">${esc(titleCase(observation.source||"Unknown observation source"))}</div><div class="route-observation-states"><span>Availability ${pill(observation.availability, titleCase(observation.availability))}</span><span>Entitlement ${pill(observation.entitlement==="entitled"?"valid":observation.entitlement==="not_entitled"?"invalid":"stale",titleCase(observation.entitlement))}</span><span>Model fitness ${pill(fitness.state==="qualified"?"configured":fitness.state==="unqualified"?"invalid":"stale",titleCase(fitness.state||"unknown"))}</span></div><div class="row-subtitle break">Billing: ${esc(observation.billing_basis||"Unknown")}</div><div class="row-subtitle break">Source: ${esc(observation.provenance||"Unknown")}</div>${fitness.provenance?`<div class="row-subtitle break">Fitness source: ${esc(fitness.provenance)}</div>`:""}<div class="row-subtitle">Observed ${esc(fullTime(observation.observed_at))}; expires ${esc(fullTime(observation.expires_at))}</div>${observation.release?jsonDetails(observation.release,"Submitted release order"):""}`;
}
function routePreviewResult() {
  const draft=state.routePolicy;
  if (draft.busy) return `<div class="panel"><div class="panel-body padded" role="status">${icon("refresh",16)} Evaluating the current installed bindings…</div></div>`;
  if (draft.error) return `<div class="panel"><div class="panel-body padded"><div class="form-error" role="alert">${esc(draft.error)}</div><p class="muted">Review the draft and refresh the current configuration if needed, then select Preview routes.</p></div></div>`;
  const result=draft.result;
  if (!result) return `<div class="panel">${empty("No preview yet","Preview to see candidate order, owner checks and exclusion reasons.","routes","",true)}</div>`;
  const candidates=items(result.candidates),exclusions=items(result.exclusions);
  const current=result.generation===state.overview?.generation&&routePolicyAvailable();
  const rows=candidates.map(candidate=>`<tr><td><strong>${esc(candidate.order+1)}. ${esc(candidate.route_id)}</strong><div class="row-subtitle">Effective priority ${esc(candidate.priority)}</div></td><td><strong class="break">${esc(candidate.grant_id)}</strong><div class="row-subtitle break">${safeCode(candidate.provider_model)} · ${esc(candidate.model_adapter)}</div><div class="row-subtitle break">Model ${esc(candidate.model_id)}</div><div class="row-subtitle break">Harness ${esc(candidate.harness_id)} · ${esc(candidate.native_harness_kind||candidate.harness_kind)}</div></td><td>${pill("configured","Owner checks permitted")}<div class="row-subtitle">Input ${dataClass(candidate.input_class)}</div><div class="row-subtitle">Installation qualification ${esc(titleCase(candidate.installation_qualification))}</div></td><td>${candidateObservation(candidate)}</td></tr>`).join("");
  const excludedRows=exclusions.map(exclusion=>`<tr><td>${esc(exclusion.route_id)}</td><td class="break">${esc(exclusion.grant_id)}</td><td>${safeCode(exclusion.reason)}</td></tr>`).join("");
  return `<section class="panel" aria-label="Route preview results"><div class="panel-header"><div><h2>Preview results</h2><p class="subtitle">Evaluated ${esc(fullTime(result.evaluated_at))} · Input ${esc(result.input_class)}</p></div>${pill(current?"configured":"stale",current?"Preview snapshot":"Superseded or offline")}</div><div class="panel-body"><div class="route-snapshot"><div>Generation ${generationCode(result.generation,true)}</div><div>${esc(numbered(candidates.length,"candidate"))} · ${esc(numbered(exclusions.length,"exclusion"))}</div></div><div class="boundary-note${current?"":" warning"}">${icon("info",16)}<span>${current?"Owner checks reflect this snapshot. Provider and account readiness have not been probed. Preview again after a priority or observation window changes.":"The generation or connection has changed since evaluation. Refresh and preview again before using these observations."}</span></div></div>${candidates.length?`<div class="table-wrap"><table class="data-table route-results-table"><thead><tr><th>Preference</th><th>Resolved binding</th><th>Owner admission</th><th>Submitted observation</th></tr></thead><tbody>${rows}</tbody></table></div>`:empty("No eligible candidates","Review the exclusion reasons or adjust the policy and input class.","warning","",true)}${exclusions.length?`<div class="panel-section"><h3>Excluded bindings</h3></div><div class="table-wrap"><table class="data-table"><thead><tr><th>Route</th><th>Grant</th><th>Reason</th></tr></thead><tbody>${excludedRows}</tbody></table></div>`:""}</section>`;
}
function viewRoutes() {
  const draft=state.routePolicy;
  return heading("Execution bindings","Routes","Arrange installed grants, inspect route exclusions, and preview the policy against current owner authority.",'<a class="button" href="#recipes">'+icon("clock",16)+'Recipes</a>')+
    `<div class="boundary-note private">${icon("info",16)}<span>Preview only. This draft is held in the tab until sign-out or reload. Download JSON to retain it in your policy files. Recipes use their configured fixed grant.</span></div>
    <div class="route-editor-grid section-gap"><section class="panel"><div class="panel-header"><div><h2>Route preference</h2><p class="subtitle">Earlier entries take precedence unless a priority window applies.</p></div></div><div class="panel-body"><form id="route-add-form"><div class="form-field"><label for="route-add-grant">Installed grant</label><div class="route-inline"><select name="grant_id" id="route-add-grant" required><option value="">Choose a grant</option>${grantChoices()}</select><button class="button" type="submit">${icon("plus",15)}Add route</button></div></div></form><div id="route-order-list">${routeOrderList()}</div></div>
    <details class="route-options panel-section"><summary>Priority window</summary><form id="route-window-form" class="route-option-form"><div class="form-field"><label for="route-window-route">Route</label><select id="route-window-route" name="route_index" required>${routeWindowChoices()}</select></div><div class="form-field"><label for="route-window-priority">Priority</label><input id="route-window-priority" type="number" name="priority" min="-1000000" max="1000000" step="1" value="-1" required><p class="help">Lower values take precedence. Enter a start and end in local time.</p></div><div class="form-row"><div class="form-field"><label for="route-window-start">Starts</label><input id="route-window-start" name="starts_at" type="datetime-local" step="1" required></div><div class="form-field"><label for="route-window-end">Ends</label><input id="route-window-end" name="ends_at" type="datetime-local" step="1" required></div></div><div class="route-inline route-action-row"><button class="button" type="submit">Apply window</button><button class="button quiet-button" type="button" data-action="route-clear-window">Clear window</button></div></form></details>
    <details class="route-options panel-section"><summary>Submit an observation in the draft</summary><form id="route-observation-form" class="route-option-form"><div class="form-field"><label for="route-observation-grant">Installed grant</label><select id="route-observation-grant" name="grant_id" required><option value="">Choose a grant</option>${grantChoices()}</select></div><div class="form-field"><label for="route-observation-source">Observation provenance</label><input id="route-observation-source" name="provenance" maxlength="512" required placeholder="Reference to the source of the observation"></div><div class="form-row"><div class="form-field"><label for="route-observed-at">Observed at</label><input id="route-observed-at" type="datetime-local" name="observed_at" step="1" required></div><div class="form-field"><label for="route-expires-at">Expires at</label><input id="route-expires-at" type="datetime-local" name="expires_at" step="1" required></div></div><div class="form-row"><div class="form-field"><label for="route-availability">Availability</label><select id="route-availability" name="availability"><option>unknown</option><option>available</option><option>unavailable</option></select></div><div class="form-field"><label for="route-entitlement">Entitlement</label><select id="route-entitlement" name="entitlement"><option>unknown</option><option>entitled</option><option>not_entitled</option></select></div></div><div class="form-field"><label for="route-billing">Billing basis</label><input id="route-billing" name="billing_basis" maxlength="512" value="unknown" required></div><div class="form-field"><label for="route-fitness">Model fitness</label><select id="route-fitness" name="fitness"><option>unknown</option><option>qualified</option><option>unqualified</option></select></div><div class="form-field"><label for="route-fitness-source">Fitness provenance <span class="optional">for a fitness claim</span></label><input id="route-fitness-source" name="fitness_provenance" maxlength="512"></div><p class="help route-help">These are your observations. Edit the JSON to add family, class or a structured release. Provide no credentials or private task data.</p><button class="button" type="submit">${icon("plus",15)}Insert observation</button></form></details></section>
    <section class="panel"><div class="panel-header"><div><h2>Policy JSON</h2><p class="subtitle">Edit the versioned policy, or load a saved JSON document.</p></div></div><div class="panel-body"><form id="route-preview-form"><div class="form-field"><label for="route-input-class">Input class</label><select id="route-input-class" name="input_class">${routeClassChoices()}</select><p class="help">Use the class of the proposed task. Owner admission checks the grant and destinations.</p></div><div class="form-field"><label for="route-policy-json">Route policy</label><textarea class="route-json mono" id="route-policy-json" name="policy" maxlength="${ROUTE_DRAFT_MAX_BYTES}" spellcheck="false" autocomplete="off" rows="16" required>${esc(draft.text)}</textarea><p class="help" id="route-json-status" role="status">${esc(routeDraftStatus())}</p></div><div id="route-availability-note">${routeAvailabilityNote()}</div><div class="route-actions"><button class="button primary" type="submit" id="route-preview-button"${!routePolicyAvailable()||draft.busy?" disabled":""}>${icon("search",15)}${draft.busy?"Evaluating…":"Preview routes"}</button><button type="button" class="button" data-action="route-download">${icon("download",15)}Download JSON</button></div></form><div class="form-field route-file"><label for="route-policy-file">Load JSON from a file</label><input id="route-policy-file" type="file" accept="application/json,.json"><p class="help">Order, timing and observation edits reformat the JSON.</p></div></div></section></div><div id="route-preview-result" class="section-gap" aria-live="polite">${routePreviewResult()}</div>`;
}
function updateRoutePolicyParts() {
  if(state.route!=="routes"||!$("#route-policy-json"))return;
  $("#route-order-list").innerHTML=routeOrderList();
  const windowChoice=$("#route-window-route"),selected=windowChoice.value;
  windowChoice.innerHTML=routeWindowChoices();
  if([...windowChoice.options].some(option=>option.value===selected))windowChoice.value=selected;
  const previewButton=$("#route-preview-button"),draft=state.routePolicy;
  previewButton.disabled=!routePolicyAvailable()||draft.busy;
  previewButton.innerHTML=`${icon("search",15)}${draft.busy?"Evaluating…":"Preview routes"}`;
  $("#route-availability-note").innerHTML=routeAvailabilityNote();
  $("#route-json-status").textContent=routeDraftStatus();
  $("#route-preview-result").innerHTML=routePreviewResult();
}
function replaceRouteDraft(text) {
  const draft=state.routePolicy;
  draft.text=text;draft.revision++;draft.result=null;draft.error=null;
  const editor=$("#route-policy-json");if(editor&&editor.value!==text)editor.value=text;
  updateRoutePolicyParts();
}
function routeDraftError(message) {
  const draft=state.routePolicy;
  draft.error=message;draft.result=null;updateRoutePolicyParts();notify(message,true);
}
function editRouteDraft(change) {
  try {const policy=readRoutePolicy(state.routePolicy.text);change(policy);replaceRouteDraft(pretty(policy));return true;}
  catch(error){routeDraftError(error.message);return false;}
}
function addRoute(form) {
  const grantId=form.elements.grant_id.value;
  if(!grantItems().some(grant=>grant.id===grantId)){routeDraftError("Choose an installed grant.");return;}
  editRouteDraft(policy=>{
    if(policy.routes.length>=64)throw new Error("A policy can contain at most 64 routes.");
    const names=new Set(policy.routes.map(route=>route?.id));
    let index=1;while(names.has(`route-${index}`))index++;
    policy.routes.push({id:`route-${index}`,grant_ids:[grantId],selection:"specific"});
  });
}
function reorderRoute(index,offset) {
  editRouteDraft(policy=>{
    const next=index+offset;
    if(!Number.isInteger(index)||index<0||index>=policy.routes.length||next<0||next>=policy.routes.length)return;
    const [route]=policy.routes.splice(index,1);policy.routes.splice(next,0,route);
  });
  const action=offset<0?"route-up":"route-down",next=index+offset;
  $(`[data-action="${action}"][data-index="${next}"]:not(:disabled)`)?.focus();
}
function removeRoute(index) {
  editRouteDraft(policy=>{if(Number.isInteger(index)&&index>=0&&index<policy.routes.length)policy.routes.splice(index,1);});
}
function formTime(value) {return value?Math.floor(new Date(value).getTime()/1000):NaN;}
function setRouteWindow(form) {
  const index=Number(form.elements.route_index.value),priority=Number(form.elements.priority.value),
    starts_at=formTime(form.elements.starts_at.value),ends_at=formTime(form.elements.ends_at.value);
  if(!form.elements.route_index.value||!Number.isInteger(priority)||!Number.isFinite(starts_at)||!Number.isFinite(ends_at)||starts_at>=ends_at){routeDraftError("Choose a route and a valid priority interval.");return;}
  if(editRouteDraft(policy=>{
    if(!policy.routes[index]||typeof policy.routes[index]!=="object")throw new Error("Choose a valid route entry.");
    policy.routes[index].priority_override={priority,starts_at,ends_at};
  }))form.closest("details").open=false;
}
function clearRouteWindow() {
  const form=$("#route-window-form"),index=Number(form.elements.route_index.value);
  if(editRouteDraft(policy=>{if(!form.elements.route_index.value||!policy.routes[index])throw new Error("Choose a route.");delete policy.routes[index].priority_override;}))form.closest("details").open=false;
}
function addRouteObservation(form) {
  const fields=form.elements,grant=grantItems().find(item=>item.id===fields.grant_id.value),agent=findCatalog("agents",grant?.agent);
  const model=findCatalog("models",agent?.model),harness=findCatalog("harnesses",agent?.harness);
  const observed_at=formTime(fields.observed_at.value),expires_at=formTime(fields.expires_at.value),provenance=fields.provenance.value.trim();
  if(!routePolicyAvailable()||!grant||!model||!harness||!provenance||!Number.isFinite(observed_at)||!Number.isFinite(expires_at)||observed_at>=expires_at){routeDraftError("Choose a current installed grant and provide observation provenance and a valid interval.");return;}
  const fitness=fields.fitness.value,fitnessSource=fields.fitness_provenance.value.trim();
  if(fitness!=="unknown"&&!fitnessSource){routeDraftError("Provide provenance for the model fitness claim.");return;}
  const observation={grant_id:grant.id,model_id:model.id,harness_id:harness.id,generation:state.overview.generation,
    provenance,observed_at,expires_at,availability:fields.availability.value,entitlement:fields.entitlement.value,billing_basis:fields.billing_basis.value.trim()||"unknown"};
  if(fitnessSource)observation.model_fitness={state:fitness,provenance:fitnessSource};
  if(editRouteDraft(policy=>{
    if(policy.observations.some(item=>item?.grant_id===grant.id))throw new Error("An observation for this grant already exists. Edit it in the JSON draft.");
    policy.observations.push(observation);
  })){form.reset();form.closest("details").open=false;}
}
async function loadRoutePolicy(file) {
  if(!file)return;
  const draft=state.routePolicy;
  try {
    if(file.size>ROUTE_DRAFT_MAX_BYTES)throw new Error("Policy file exceeds 64 KiB.");
    const text=await file.text();readRoutePolicy(text);
    if(state.routePolicy===draft)replaceRouteDraft(text);
  }catch(error){if(state.routePolicy===draft)routeDraftError(error.message);}
}
function downloadRoutePolicy() {
  const text=state.routePolicy.text;
  try {readRoutePolicy(text);}catch(error){routeDraftError(error.message);return;}
  const url=URL.createObjectURL(new Blob([text+"\n"],{type:"application/json"})),anchor=document.createElement("a");
  anchor.href=url;anchor.download="sovite-route-policy.json";anchor.click();setTimeout(()=>URL.revokeObjectURL(url),5000);
}
async function submitRoutePreview(form) {
  const draft=state.routePolicy;
  if(draft.busy)return;
  if(!routePolicyAvailable()){routeDraftError("Refresh the current grants and catalog before previewing.");return;}
  try {
    const policy=readRoutePolicy(draft.text);
    if(!policy.routes.length)throw new Error("Add at least one route before previewing.");
  }catch(error){routeDraftError(error.message);return;}
  const generation=state.overview.generation,revision=draft.revision;
  // Preserve the supplied JSON text inside the request so server-side duplicate
  // key rejection remains effective even for a hand-edited policy file.
  const body=`{"policy":${draft.text},"expected_generation":${JSON.stringify(generation)}${draft.inputClass?`,"input_class":${JSON.stringify(draft.inputClass)}`:""}}`;
  draft.busy=true;draft.error=null;draft.result=null;updateRoutePolicyParts();
  try {
    const result=await api("/api/route-policy/preview",{method:"POST",body});
    if(state.routePolicy===draft&&draft.revision===revision)draft.result=result;
  }catch(error){if(state.routePolicy===draft&&draft.revision===revision)draft.error=error.message;}
  finally{if(state.routePolicy===draft){draft.busy=false;updateRoutePolicyParts();
    if(state.route==="routes"&&draft.revision===revision)$("#route-preview-result")?.scrollIntoView({block:"nearest"});}}
}
