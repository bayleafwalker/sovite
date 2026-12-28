/* Route policy preview. The JSON draft lives in the current operator session. */
"use strict";

const ROUTE_POLICY_VERSION = "sovite.route-policy/v1";
const ROUTE_DRAFT_MAX_BYTES = 65536;
const PROVIDER_ROUTE_TYPES = {
  claude:{native_harness_kind:"native-claude"},
  codex:{native_harness_kind:"native-codex"},
  opencode:{native_harness_kind:"native-opencode"},
  "raw-api":{harness_kind:"tool-agent",model_adapter:"openai-compatible",model_boundary:"public"},
  "private-inference":{harness_kind:"tool-agent",model_boundary:"private"},
};


function freshRoutePolicyDraft() {
  return {text:JSON.stringify({schema_version:ROUTE_POLICY_VERSION,routes:[],observations:[]},null,2),
    inputClass:"",revision:0,result:null,error:null,busy:false,policyName:"",saved:null,
    history:[],nextHistory:null,storageBusy:false,storageError:null,storageNotice:null};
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
  const binding=[route.native_harness_kind||route.harness_kind,route.model_adapter,route.model_boundary?`${route.model_boundary} model destination`:"",route.model_family?`Family ${route.model_family}`:"",route.model_class?`Class ${route.model_class}`:""].filter(Boolean).join(" · ");
  return [grants,selector==="{}"&&binding?"":selector,binding].filter(Boolean).join(" · ") || "No grant selection";
}
function routeTrialText(route,result) {
  const trial=route?.trial;if(!trial)return "";
  if(typeof trial.id!=="string"||!Number.isInteger(trial.basis_points)||!Number.isFinite(trial.starts_at)||!Number.isFinite(trial.ends_at))return "Invalid model trial";
  const phase=!result?"Pending preview":result.evaluated_at<trial.starts_at?"Not active":result.evaluated_at>=trial.ends_at?"Expired at preview":trial.basis_points===0?"No occurrences":`${trial.basis_points/100}% conditional cohort`;
  return `Trial ${trial.id} · ${phase} · ${fullTime(trial.starts_at)} – ${fullTime(trial.ends_at)}`;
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
    `<li><span class="route-number">${index+1}</span><div class="route-order-text"><strong class="break">${esc(route?.id||"Unnamed route")}</strong><div class="row-subtitle break">${esc(routeSummary(route))}</div><div class="row-subtitle">${esc(titleCase(route?.selection||"Unknown selection"))}</div>${route?.priority_override?`<div class="route-window break">${esc(routeWindowText(route,result))}</div>`:""}${route?.trial?`<div class="route-window break">${esc(routeTrialText(route,result))}</div>`:""}</div><div class="route-order-actions"><button type="button" class="icon-button" data-action="route-up" data-index="${index}" aria-label="Move route ${index+1} up"${index===0?" disabled":""}>${icon("up",16)}</button><button type="button" class="icon-button" data-action="route-down" data-index="${index}" aria-label="Move route ${index+1} down"${index===policy.routes.length-1?" disabled":""}>${icon("down",16)}</button><button type="button" class="icon-button" data-action="route-remove" data-index="${index}" aria-label="Remove route ${index+1}">${icon("close",16)}</button></div></li>`).join("")}</ol>`;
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
  const offer=observation.offer,now=state.routePolicy.result?.evaluated_at;
  const offerState=offer&&(!(now>=offer.observed_at&&now<offer.expires_at)?"outside offer window":offer.billing_basis!==observation.billing_basis?"basis differs from submitted billing basis":"active observation window");
  const offerView=offer?`<div class="row-subtitle break">Offer observation: ${esc(offer.reduction_percent)}% unit-cost reduction · ${esc(offer.billing_basis)} · ${esc(offerState)}</div><div class="row-subtitle break">Offer source: ${esc(offer.provenance)} · ${esc(fullTime(offer.observed_at))} – ${esc(fullTime(offer.expires_at))}</div>`:"";
  return `<div class="row-subtitle">${esc(titleCase(observation.source||"Unknown observation source"))}</div><div class="route-observation-states"><span>Availability ${pill(observation.availability, titleCase(observation.availability))}</span><span>Entitlement ${pill(observation.entitlement==="entitled"?"valid":observation.entitlement==="not_entitled"?"invalid":"stale",titleCase(observation.entitlement))}</span><span>Model fitness ${pill(fitness.state==="qualified"?"configured":fitness.state==="unqualified"?"invalid":"stale",titleCase(fitness.state||"unknown"))}</span></div><div class="row-subtitle break">Billing: ${esc(observation.billing_basis||"Unknown")}</div><div class="row-subtitle break">Source: ${esc(observation.provenance||"Unknown")}</div>${fitness.provenance?`<div class="row-subtitle break">Fitness source: ${esc(fitness.provenance)}</div>`:""}<div class="row-subtitle">Observed ${esc(fullTime(observation.observed_at))}; expires ${esc(fullTime(observation.expires_at))}</div>${offerView}${observation.release?jsonDetails(observation.release,"Submitted release order"):""}`;
}
function routePreviewResult() {
  const draft=state.routePolicy;
  if (draft.busy) return `<div class="panel"><div class="panel-body padded" role="status">${icon("refresh",16)} Evaluating the current installed bindings…</div></div>`;
  if (draft.error) return `<div class="panel"><div class="panel-body padded"><div class="form-error" role="alert">${esc(draft.error)}</div><p class="muted">Review the draft and refresh the current configuration if needed, then select Preview routes.</p></div></div>`;
  const result=draft.result;
  if (!result) return `<div class="panel">${empty("No preview yet","Preview to see candidate order, owner checks and exclusion reasons.","routes","",true)}</div>`;
  const candidates=items(result.candidates),exclusions=items(result.exclusions);
  const current=result.generation===state.overview?.generation&&routePolicyAvailable();
  const saved=result.saved_policy;
  const origin=saved?`<div class="route-generation">Saved ${esc(saved.policy_id)} · revision ${esc(saved.revision_number)} ${generationCode(saved.revision,true)} · policy digest ${generationCode(saved.policy_digest,true)}${saved.revision!==saved.current_revision_at_read?" (historical at read)":""}</div>`:'<div class="route-generation">In-tab draft preview</div>';
  const rows=candidates.map(candidate=>`<tr><td><strong>${esc(candidate.order+1)}. ${esc(candidate.route_id)}</strong><div class="row-subtitle">Effective priority ${esc(candidate.priority)}</div>${candidate.trial_eligibility==="conditional_occurrence_required"?`<div class="row-subtitle">Conditional trial eligibility; actual authenticated occurrence cohort required</div>`:""}</td><td><strong class="break">${esc(candidate.grant_id)}</strong><div class="row-subtitle break">${safeCode(candidate.provider_model)} · ${esc(candidate.model_adapter)}</div><div class="row-subtitle break">Model ${esc(candidate.model_id)}</div><div class="row-subtitle break">Harness ${esc(candidate.harness_id)} · ${esc(candidate.native_harness_kind||candidate.harness_kind)}</div>${candidate.model_boundary?`<div class="row-subtitle">${esc(titleCase(candidate.model_boundary))} model destination</div>`:""}</td><td>${pill("configured","Owner checks permitted")}<div class="row-subtitle">Input ${dataClass(candidate.input_class)}</div><div class="row-subtitle">Installation qualification ${esc(titleCase(candidate.installation_qualification))}</div></td><td>${candidateObservation(candidate)}</td></tr>`).join("");
  const excludedRows=exclusions.map(exclusion=>`<tr><td>${esc(exclusion.route_id)}</td><td class="break">${esc(exclusion.grant_id)}</td><td>${safeCode(exclusion.reason)}</td></tr>`).join("");
  return `<section class="panel" aria-label="Route preview results"><div class="panel-header"><div><h2>Preview results</h2><p class="subtitle">Evaluated ${esc(fullTime(result.evaluated_at))} · Input ${esc(result.input_class)}</p></div>${pill(current?"configured":"stale",current?"Preview snapshot":"Superseded or offline")}</div><div class="panel-body"><div class="route-snapshot"><div>Generation ${generationCode(result.generation,true)}</div><div>${esc(numbered(candidates.length,"candidate"))} · ${esc(numbered(exclusions.length,"exclusion"))}</div></div>${origin}<div class="boundary-note${current?"":" warning"}">${icon("info",16)}<span>${current?"Owner checks reflect this snapshot. Provider and account readiness have not been probed. Preview again after a priority or observation window changes.":"The generation or connection has changed since evaluation. Refresh and preview again before using these observations."}</span></div></div>${candidates.length?`<div class="table-wrap"><table class="data-table route-results-table"><thead><tr><th>Preference</th><th>Resolved binding</th><th>Owner admission</th><th>Submitted observation</th></tr></thead><tbody>${rows}</tbody></table></div>`:empty("No eligible candidates","Review the exclusion reasons or adjust the policy and input class.","warning","",true)}${exclusions.length?`<div class="panel-section"><h3>Excluded bindings</h3></div><div class="table-wrap"><table class="data-table"><thead><tr><th>Route</th><th>Grant</th><th>Reason</th></tr></thead><tbody>${excludedRows}</tbody></table></div>`:""}</section>`;
}
function viewRoutes() {
  const draft=state.routePolicy;
  return heading("Execution bindings","Routes","Arrange installed grants, inspect route exclusions, and preview the policy against current owner authority.",'<a class="button" href="#recipes">'+icon("clock",16)+'Recipes</a>')+
    `<div class="boundary-note private">${icon("info",16)}<span>Preview only. Save named preferences or download JSON. Observations stay in the tab until sign-out or reload. Recipes use their configured fixed grant.</span></div>
    <section class="panel section-gap route-policy-storage" id="stored-route-policies">${viewStoredRoutePolicies()}</section>
    <div class="route-editor-grid section-gap"><section class="panel"><div class="panel-header"><div><h2>Route preference</h2><p class="subtitle">Earlier entries take precedence unless a priority window applies.</p></div></div><div class="panel-body"><form id="route-add-form"><div class="form-field"><label for="route-add-grant">Installed grant</label><div class="route-inline"><select name="grant_id" id="route-add-grant" required><option value="">Choose a grant</option>${grantChoices()}</select><button class="button" type="submit">${icon("plus",15)}Add route</button></div></div></form><details class="route-options panel-section"><summary>Provider preference</summary><form id="route-provider-form" class="route-option-form"><div class="form-field"><label for="route-provider-kind">Provider route</label><select id="route-provider-kind" name="provider_kind" required><option value="claude">Claude Code</option><option value="codex">Codex</option><option value="opencode">OpenCode</option><option value="raw-api">Public API</option><option value="private-inference">Private inference / API</option></select></div><div class="form-field"><label for="route-provider-selection">Model selection</label><select id="route-provider-selection" name="selection"><option value="specific">Installed binding order</option><option value="latest_qualified">Latest qualified</option></select></div><div class="form-field"><label for="route-provider-family">Model family <span class="optional">optional</span></label><input id="route-provider-family" name="model_family" maxlength="96" placeholder="Reviewed family identifier"></div><div class="form-field"><label for="route-provider-class">Model class <span class="optional">optional</span></label><input id="route-provider-class" name="model_class" maxlength="96" placeholder="Reviewed class identifier"><p class="help">Latest qualified selection requires a family or class and current structured release evidence.</p></div><button type="submit" class="button">${icon("plus",15)}Add provider route</button><button type="button" class="button" data-action="route-provider-default" id="route-provider-default"${parsedRoutePolicy()?.routes.length?" disabled":""}>Use preferred order</button></form></details><div id="route-order-list">${routeOrderList()}</div></div>
    <details class="route-options panel-section"><summary>Priority window</summary><form id="route-window-form" class="route-option-form"><div class="form-field"><label for="route-window-route">Route</label><select id="route-window-route" name="route_index" required>${routeWindowChoices()}</select></div><div class="form-field"><label for="route-window-priority">Priority</label><input id="route-window-priority" type="number" name="priority" min="-1000000" max="1000000" step="1" value="-1" required><p class="help">Lower values take precedence. Enter a start and end in local time.</p></div><div class="form-row"><div class="form-field"><label for="route-window-start">Starts</label><input id="route-window-start" name="starts_at" type="datetime-local" step="1" required></div><div class="form-field"><label for="route-window-end">Ends</label><input id="route-window-end" name="ends_at" type="datetime-local" step="1" required></div></div><div class="route-inline route-action-row"><button class="button" type="submit">Apply window</button><button class="button quiet-button" type="button" data-action="route-clear-window">Clear window</button></div></form></details>
    <details class="route-options panel-section"><summary>Model trial</summary><form id="route-trial-form" class="route-option-form"><div class="form-field"><label for="route-trial-route">Route</label><select id="route-trial-route" name="route_index" required>${routeWindowChoices()}</select></div><div class="form-field"><label for="route-trial-id">Trial ID</label><input id="route-trial-id" name="trial_id" maxlength="96" placeholder="new-model-trial" required></div><div class="form-field"><label for="route-trial-percent">Trial allocation (%)</label><input id="route-trial-percent" name="percent" type="number" min="0" max="100" step="0.01" value="10" required><p class="help">The allocation filters new authenticated occurrences. Current owner evidence and budget are required for dispatch.</p></div><div class="form-row"><div class="form-field"><label for="route-trial-start">Trial starts</label><input id="route-trial-start" name="starts_at" type="datetime-local" step="1" required></div><div class="form-field"><label for="route-trial-end">Trial ends</label><input id="route-trial-end" name="ends_at" type="datetime-local" step="1" required></div></div><div class="route-inline route-action-row"><button class="button" type="submit">Apply trial</button><button class="button quiet-button" type="button" data-action="route-clear-trial">Clear trial</button></div></form></details>
    <details class="route-options panel-section"><summary>Submit an observation in the draft</summary><form id="route-observation-form" class="route-option-form"><div class="form-field"><label for="route-observation-grant">Installed grant</label><select id="route-observation-grant" name="grant_id" required><option value="">Choose a grant</option>${grantChoices()}</select></div><div class="form-field"><label for="route-observation-source">Observation provenance</label><input id="route-observation-source" name="provenance" maxlength="512" required placeholder="Reference to the source of the observation"></div><div class="form-row"><div class="form-field"><label for="route-observed-at">Observed at</label><input id="route-observed-at" type="datetime-local" name="observed_at" step="1" required></div><div class="form-field"><label for="route-expires-at">Expires at</label><input id="route-expires-at" type="datetime-local" name="expires_at" step="1" required></div></div><div class="form-row"><div class="form-field"><label for="route-availability">Availability</label><select id="route-availability" name="availability"><option>unknown</option><option>available</option><option>unavailable</option></select></div><div class="form-field"><label for="route-entitlement">Entitlement</label><select id="route-entitlement" name="entitlement"><option>unknown</option><option>entitled</option><option>not_entitled</option></select></div></div><div class="form-field"><label for="route-billing">Billing basis</label><input id="route-billing" name="billing_basis" maxlength="512" value="unknown" required></div><div class="form-field"><label for="route-fitness">Model fitness</label><select id="route-fitness" name="fitness"><option>unknown</option><option>qualified</option><option>unqualified</option></select></div><div class="form-field"><label for="route-fitness-source">Fitness provenance <span class="optional">for a fitness claim</span></label><input id="route-fitness-source" name="fitness_provenance" maxlength="512"></div><fieldset><legend>Optional unit-cost offer observation</legend><div class="form-field"><label for="route-offer-percent">Reduction percent</label><input id="route-offer-percent" name="offer_percent" type="number" min="1" max="100" step="1" placeholder="50"></div><div class="form-field"><label for="route-offer-provenance">Offer provenance</label><input id="route-offer-provenance" name="offer_provenance" maxlength="512" placeholder="Public source and offer reference"></div><div class="form-field"><label for="route-offer-billing">Offer billing basis</label><input id="route-offer-billing" name="offer_billing_basis" maxlength="512" placeholder="Eligible API unit cost"></div><div class="form-row"><div class="form-field"><label for="route-offer-observed">Offer observed at</label><input id="route-offer-observed" name="offer_observed_at" type="datetime-local" step="1"></div><div class="form-field"><label for="route-offer-expires">Offer expires at</label><input id="route-offer-expires" name="offer_expires_at" type="datetime-local" step="1"></div></div></fieldset><p class="help route-help">These are operator supplied observations, not authority. Edit the JSON to add family, class or a structured release. Provide no credentials or private task data.</p><button class="button" type="submit">${icon("plus",15)}Insert observation</button></form></details></section>
    <section class="panel"><div class="panel-header"><div><h2>Policy JSON</h2><p class="subtitle">Edit the versioned policy, or load a saved JSON document.</p></div></div><div class="panel-body"><form id="route-preview-form"><div class="form-field"><label for="route-input-class">Input class</label><select id="route-input-class" name="input_class">${routeClassChoices()}</select><p class="help">Use the class of the proposed task. Owner admission checks the grant and destinations.</p></div><div class="form-field"><label for="route-policy-json">Route policy</label><textarea class="route-json mono" id="route-policy-json" name="policy" maxlength="${ROUTE_DRAFT_MAX_BYTES}" spellcheck="false" autocomplete="off" rows="16" required>${esc(draft.text)}</textarea><p class="help" id="route-json-status" role="status">${esc(routeDraftStatus())}</p></div><div id="route-availability-note">${routeAvailabilityNote()}</div><div class="route-actions"><button class="button primary" type="submit" id="route-preview-button"${!routePolicyAvailable()||draft.busy?" disabled":""}>${icon("search",15)}${draft.busy?"Evaluating…":"Preview routes"}</button><button type="button" class="button" id="route-preview-saved" data-action="route-preview-saved"${!savedPreferencesMatch()||!routePolicyAvailable()||!routeStorageAvailable()||draft.busy?" disabled":""}>Preview saved revision</button><button type="button" class="button" data-action="route-download">${icon("download",15)}Download JSON</button></div></form><div class="form-field route-file"><label for="route-policy-file">Load JSON from a file</label><input id="route-policy-file" type="file" accept="application/json,.json"><p class="help">Order, timing and observation edits reformat the JSON.</p></div></div></section></div><div id="route-preview-result" class="section-gap" aria-live="polite">${routePreviewResult()}</div>`;
}
function updateRoutePolicyParts() {
  if(state.route!=="routes"||!$("#route-policy-json"))return;
  $("#route-order-list").innerHTML=routeOrderList();
  if($("#route-provider-default"))$("#route-provider-default").disabled=!!parsedRoutePolicy()?.routes.length;
  for(const choice of [$("#route-window-route"),$("#route-trial-route")]){
    const selected=choice.value;
    choice.innerHTML=routeWindowChoices();
    if([...choice.options].some(option=>option.value===selected))choice.value=selected;
  }
  const previewButton=$("#route-preview-button"),draft=state.routePolicy;
  previewButton.disabled=!routePolicyAvailable()||draft.busy;
  previewButton.innerHTML=`${icon("search",15)}${draft.busy?"Evaluating…":"Preview routes"}`;
  $("#route-availability-note").innerHTML=routeAvailabilityNote();
  $("#route-json-status").textContent=routeDraftStatus();
  $("#route-preview-result").innerHTML=routePreviewResult();
  updateSavedRouteStatus();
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
function addProviderRoute(form) {
  const kind=form.elements.provider_kind.value,selection=form.elements.selection.value,
    family=form.elements.model_family.value.trim(),modelClass=form.elements.model_class.value.trim();
  const validId=value=>!value||/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/.test(value);
  if(!Object.hasOwn(PROVIDER_ROUTE_TYPES,kind)||!validId(family)||!validId(modelClass)||!['specific','latest_qualified'].includes(selection)){
    routeDraftError("Choose a provider route and valid model identifiers.");return;
  }
  if(selection==="latest_qualified"&&!family&&!modelClass){routeDraftError("Choose a model family or model class for latest qualified selection.");return;}
  editRouteDraft(policy=>{
    if(policy.routes.length>=64)throw new Error("A policy can contain at most 64 routes.");
    const names=new Set(policy.routes.map(route=>route?.id));let id=kind,index=2;
    while(names.has(id))id=`${kind}-${index++}`;
    const route={id,selector:{},selection,...PROVIDER_ROUTE_TYPES[kind]};
    if(family)route.model_family=family;if(modelClass)route.model_class=modelClass;
    policy.routes.push(route);
  });
}
function addPreferredProviderOrder() {
  editRouteDraft(policy=>{
    if(policy.routes.length)throw new Error("Use an empty draft for the preferred order.");
    for(const [id,binding] of Object.entries(PROVIDER_ROUTE_TYPES))policy.routes.push({id,selector:{},selection:"specific",...binding});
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
function setRouteTrial(form) {
  const fields=form.elements,index=Number(fields.route_index.value),id=fields.trial_id.value.trim(),percent=fields.percent.value.trim(),
    starts_at=formTime(fields.starts_at.value),ends_at=formTime(fields.ends_at.value);
  if(!fields.route_index.value||!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$/.test(id)||!/^(?:[0-9]{1,2}(?:\.[0-9]{1,2})?|100(?:\.0{1,2})?)$/.test(percent)||!Number.isFinite(starts_at)||!Number.isFinite(ends_at)||starts_at>=ends_at){routeDraftError("Choose a route, trial ID, allocation from 0 to 100%, and a valid trial interval.");return;}
  if(editRouteDraft(policy=>{
    if(!policy.routes[index]||typeof policy.routes[index]!=="object")throw new Error("Choose a valid route entry.");
    policy.routes[index].trial={id,basis_points:Math.round(Number(percent)*100),starts_at,ends_at};
  }))form.closest("details").open=false;
}
function clearRouteTrial() {
  const form=$("#route-trial-form"),index=Number(form.elements.route_index.value);
  if(editRouteDraft(policy=>{if(!form.elements.route_index.value||!policy.routes[index])throw new Error("Choose a route.");delete policy.routes[index].trial;}))form.closest("details").open=false;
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
  const offerPercent=fields.offer_percent.value.trim(),offerSource=fields.offer_provenance.value.trim(),offerBasis=fields.offer_billing_basis.value.trim();
  if(offerPercent||offerSource||offerBasis||fields.offer_observed_at.value||fields.offer_expires_at.value){
    const offerObserved=formTime(fields.offer_observed_at.value),offerExpires=formTime(fields.offer_expires_at.value),percent=Number(offerPercent);
    if(!/^\d+$/.test(offerPercent)||percent<1||percent>100||!offerSource||!offerBasis||offerBasis.toLowerCase()==="unknown"||!Number.isFinite(offerObserved)||!Number.isFinite(offerExpires)||offerObserved>=offerExpires){routeDraftError("A unit-cost offer needs a 1–100% reduction, provenance, billing basis and valid observation interval.");return;}
    observation.offer={kind:"unit_cost_reduction",reduction_percent:percent,provenance:offerSource,billing_basis:offerBasis,observed_at:offerObserved,expires_at:offerExpires};
  }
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
    let text=await file.text();
    const parsed=JSON.parse(text);
    if(parsed&&typeof parsed==="object"&&!Array.isArray(parsed)&&Object.keys(parsed).length===2&&
        Object.hasOwn(parsed,"schema_version")&&Object.hasOwn(parsed,"routes")){text=text.trimEnd().slice(0,-1)+',"observations":[]}';}
    readRoutePolicy(text);
    if(state.routePolicy===draft)replaceRouteDraft(text);
  }catch(error){if(state.routePolicy===draft)routeDraftError(error.message);}
}
function downloadRoutePolicy() {
  const text=state.routePolicy.text;
  try {readRoutePolicy(text);}catch(error){routeDraftError(error.message);return;}
  const url=URL.createObjectURL(new Blob([text+"\n"],{type:"application/json"})),anchor=document.createElement("a");
  anchor.href=url;anchor.download="sovite-route-policy.json";anchor.click();setTimeout(()=>URL.revokeObjectURL(url),5000);
}
async function submitRoutePreview(form,useSaved=false) {
  const draft=state.routePolicy;
  if(draft.busy)return;
  if(!routePolicyAvailable()){routeDraftError("Refresh the current grants and catalog before previewing.");return;}
  let policy;
  try {
    policy=readRoutePolicy(draft.text);
    if(!policy.routes.length)throw new Error("Add at least one route before previewing.");
    if(useSaved&&(!savedPreferencesMatch()||!routeStorageAvailable()))throw new Error("Load or save matching route preferences before previewing a saved revision.");
  }catch(error){routeDraftError(error.message);return;}
  const generation=state.overview.generation,revision=draft.revision;
  // Preserve the supplied JSON text inside the request so server-side duplicate
  // key rejection remains effective even for a hand-edited policy file.
  const path=useSaved?`${routePolicyPath(draft.saved.policy_id)}/preview`:"/api/route-policy/preview";
  const body=useSaved?JSON.stringify({revision:draft.saved.revision,observations:policy.observations,expected_generation:generation,
    ...(draft.inputClass?{input_class:draft.inputClass}:{})}):`{"policy":${draft.text},"expected_generation":${JSON.stringify(generation)}${draft.inputClass?`,"input_class":${JSON.stringify(draft.inputClass)}`:""}}`;
  draft.busy=true;draft.error=null;draft.result=null;updateRoutePolicyParts();
  try {
    const result=await api(path,{method:"POST",body});
    if(state.routePolicy===draft&&draft.revision===revision)draft.result=result;
  }catch(error){if(state.routePolicy===draft&&draft.revision===revision)draft.error=error.message;}
  finally{if(state.routePolicy===draft){draft.busy=false;updateRoutePolicyParts();
    if(state.route==="routes"&&draft.revision===revision)$("#route-preview-result")?.scrollIntoView({block:"nearest"});}}
}

function routePreferences(document) {
  return {schema_version:document.schema_version,routes:document.routes};
}
function canonicalPreference(value) {
  if(Array.isArray(value))return value.map(canonicalPreference);
  if(value&&typeof value==="object")return Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonicalPreference(value[key])]));
  return value;
}
function savedPreferencesMatch() {
  const draft=state.routePolicy,document=parsedRoutePolicy();
  return !!draft.saved&&draft.policyName===draft.saved.policy_id&&!!document&&
    JSON.stringify(canonicalPreference(routePreferences(document)))===JSON.stringify(canonicalPreference(draft.saved.policy));
}
function routeStorageAvailable() {
  return state.online&&!state.errors.routePolicies&&!!state.data.routePolicies;
}
function savedRoutePolicyStatus() {
  const draft=state.routePolicy,record=draft.saved;
  if(!record)return `<p class="muted route-generation">No saved revision loaded. Save a new named policy or load one from the installation.</p>`;
  const listed=items(state.data.routePolicies).find(item=>item.policy_id===record.policy_id);
  const observedHead=draft.history.find(item=>item.revision===record.current_revision);
  const knownHeadNumber=observedHead?.revision_number||(record.revision===record.current_revision?record.revision_number:null);
  const current=listed&&knownHeadNumber!==null&&listed.revision_number>knownHeadNumber?listed.revision:record.current_revision;
  const matches=savedPreferencesMatch();
  return `<div class="route-saved-status"><div><strong>${esc(record.policy_id)}</strong> · Revision ${esc(record.revision_number)} ${pill(record.revision===current?"configured":"historical",record.revision===current?"Current revision":"Historical revision")}</div><div class="row-subtitle break">Revision ${generationCode(record.revision,true)}</div><div class="row-subtitle break">Policy digest ${generationCode(record.policy_digest,true)}</div><div class="row-subtitle">${matches?"Draft preferences match the saved revision. Observations remain separate.":"Draft preferences or name changed. Save a revision or preview the draft."}</div>${record.revision!==current?`<div class="row-subtitle break">Current head ${generationCode(current,true)}. Load current to edit.</div>`:""}</div>`;
}
function viewStoredRoutePolicies() {
  const draft=state.routePolicy,records=items(state.data.routePolicies),busy=draft.storageBusy,
    unavailable=!routeStorageAvailable(),disabled=busy||unavailable?" disabled":"";
  const options=records.map(record=>`<option value="${esc(record.policy_id)}">Revision ${esc(record.revision_number)}</option>`).join("");
  const history=draft.history.map(record=>`<option value="${esc(record.revision)}"${record.revision===draft.saved?.revision?" selected":""}>Revision ${esc(record.revision_number)} · ${esc(fullTime(record.created_at))} · ${esc(shortId(record.revision))}</option>`).join("");
  return `<div class="panel-header"><div><h2>Saved preferences</h2><p class="subtitle">Versioned route preferences persist independently of the platform bundle. Submitted observations stay in your draft.</p></div>${pill(unavailable?"stale":"configured",unavailable?"Unavailable":"Private installation")}</div><div class="panel-body"><form id="route-policy-save-form"><div class="form-field"><label for="stored-route-id">Policy name</label><div class="route-inline"><input id="stored-route-id" name="policy_id" value="${esc(draft.policyName)}" list="stored-route-names" maxlength="96" autocomplete="off" placeholder="Name a policy"> <datalist id="stored-route-names">${options}</datalist><button class="button" type="button" data-action="route-load-current"${disabled}>Load current</button><button class="button primary" type="submit"${disabled}>Save preferences</button><button class="button" type="button" data-action="route-download-preferences">${icon("download",15)}Download preferences</button></div><p class="help">Save creates a new revision from the loaded base, or creates a new named policy. Loading replaces route preferences and retains parsed draft observations.</p></div></form><div id="stored-route-status">${savedRoutePolicyStatus()}</div>${state.data.routePolicies?.next_after?`<button class="button small" data-action="route-more-names"${disabled}>More policy names</button>`:""}${draft.saved?`<div class="route-history form-field"><label for="stored-route-revision">Revision history</label><div class="route-inline"><select id="stored-route-revision">${history}</select><button class="button" type="button" data-action="route-load-revision"${disabled||!history?" disabled":""}>Load revision</button>${draft.nextHistory?`<button class="button" type="button" data-action="route-more-revisions"${disabled}>Older revisions</button>`:""}</div></div>`:""}${unavailable?`<p class="boundary-note warning">${icon("warning",16)}<span>${esc(state.errors.routePolicies?.message||"Saved preferences are unavailable; refresh the operator connection.")}</span></p>`:""}${draft.storageError?`<div class="form-error" role="alert">${esc(draft.storageError)}</div>`:""}${draft.storageNotice?`<p class="route-generation" role="status">${esc(draft.storageNotice)}</p>`:""}${busy?'<p class="muted" role="status">Contacting the preference owner…</p>':""}</div>`;
}
function updateSavedRouteStatus() {
  if(state.route!=="routes")return;
  const status=$("#stored-route-status");if(status)status.innerHTML=savedRoutePolicyStatus();
  const button=$("#route-preview-saved");if(button)button.disabled=!savedPreferencesMatch()||!routePolicyAvailable()||!routeStorageAvailable()||state.routePolicy.busy;
}
function renderStoredRoutePolicies() {
  if(state.route!=="routes")return;
  const panel=$("#stored-route-policies");if(panel)panel.innerHTML=viewStoredRoutePolicies();
  updateSavedRouteStatus();
}
function routePolicyPath(name) {return `/api/route-policies/${encodeURIComponent(name)}`;}
function validateRoutePolicyName(name) {
  if(!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/.test(name))throw new Error("Enter a policy name using letters, numbers, dots, underscores, colons or hyphens.");
}
function routeStorageError(message) {
  state.routePolicy.storageError=message;state.routePolicy.storageNotice=null;renderStoredRoutePolicies();
}
async function loadRouteHistory(draft,name,fromRevision=null) {
  const query=fromRevision?`?from_revision=${encodeURIComponent(fromRevision)}`:"";
  const result=await api(`${routePolicyPath(name)}/revisions${query}`);
  if(state.routePolicy!==draft||draft.saved?.policy_id!==name)return;
  draft.history=fromRevision?[...draft.history,...items(result)]:items(result);
  draft.nextHistory=result.next_from_revision;
  draft.saved.current_revision=result.current_revision;
}
async function refreshStoredRouteList(draft) {
  try {const result=await api("/api/route-policies?limit=100");
    if(state.routePolicy===draft){state.data.routePolicies=result;delete state.errors.routePolicies;}}
  catch(error){if(state.routePolicy===draft)state.errors.routePolicies=error;}
}
function adoptStoredPolicy(draft,record,replaceDocument) {
  const observations=parsedRoutePolicy()?.observations||[];
  draft.saved=record;draft.policyName=record.policy_id;draft.history=[];draft.nextHistory=null;
  if(replaceDocument)replaceRouteDraft(pretty({...record.policy,observations}));
}
async function loadStoredPolicy(revision=null) {
  const draft=state.routePolicy,name=revision?draft.saved?.policy_id:draft.policyName,editRevision=draft.revision;
  if(draft.storageBusy)return;
  if(!routeStorageAvailable()){routeStorageError("Saved preferences are unavailable. Refresh before loading.");return;}
  try{validateRoutePolicyName(name||"");}catch(error){routeStorageError(error.message);return;}
  draft.storageBusy=true;draft.storageError=null;draft.storageNotice=null;renderStoredRoutePolicies();
  try {
    const record=await api(routePolicyPath(name)+(revision?`/revisions/${encodeURIComponent(revision)}`:""));
    if(state.routePolicy!==draft)return;
    if(draft.revision!==editRevision)throw new Error("Draft changed while loading. Load again to replace the route preferences.");
    adoptStoredPolicy(draft,record,true);
    draft.storageNotice=`Loaded ${record.policy_id} revision ${record.revision_number}.`;
    await loadRouteHistory(draft,name);
  }catch(error){if(state.routePolicy===draft)draft.storageError=error.message;}
  finally{if(state.routePolicy===draft){draft.storageBusy=false;renderStoredRoutePolicies();}}
}
async function saveStoredPolicy() {
  const draft=state.routePolicy,name=draft.policyName,editRevision=draft.revision;
  if(draft.storageBusy)return;
  if(!routeStorageAvailable()){routeStorageError("Saved preferences are unavailable. Refresh before saving.");return;}
  let preferences;
  try {validateRoutePolicyName(name);preferences=routePreferences(readRoutePolicy(draft.text));}
  catch(error){routeStorageError(error.message);return;}
  const expected_revision=draft.saved?.policy_id===name?draft.saved.revision:null;
  draft.storageBusy=true;draft.storageError=null;draft.storageNotice=null;renderStoredRoutePolicies();
  try {
    const record=await api(routePolicyPath(name),{method:"PUT",body:JSON.stringify({expected_revision,policy:preferences})});
    if(state.routePolicy!==draft)return;
    const unchanged=draft.revision===editRevision;
    adoptStoredPolicy(draft,record,unchanged);
    draft.storageNotice=`${record.replayed?"Recovered saved":"Saved"} ${record.policy_id} revision ${record.revision_number}.${unchanged?"":" Newer draft edits are unsaved."}`;
    await Promise.all([loadRouteHistory(draft,name),refreshStoredRouteList(draft)]);
  }catch(error){if(state.routePolicy===draft)draft.storageError=error.message;}
  finally{if(state.routePolicy===draft){draft.storageBusy=false;renderStoredRoutePolicies();}}
}
async function loadMoreRouteRevisions() {
  const draft=state.routePolicy;if(!draft.saved||!draft.nextHistory||draft.storageBusy)return;
  draft.storageBusy=true;renderStoredRoutePolicies();
  try {await loadRouteHistory(draft,draft.saved.policy_id,draft.nextHistory);}
  catch(error){if(state.routePolicy===draft)draft.storageError=error.message;}
  finally{if(state.routePolicy===draft){draft.storageBusy=false;renderStoredRoutePolicies();}}
}
async function loadMoreRoutePolicyNames() {
  const draft=state.routePolicy,cursor=state.data.routePolicies?.next_after;if(!cursor||draft.storageBusy)return;
  draft.storageBusy=true;renderStoredRoutePolicies();
  try {
    const page=await api(`/api/route-policies?limit=100&after=${encodeURIComponent(cursor)}`);
    if(state.routePolicy===draft){state.data.routePolicies={items:[...items(state.data.routePolicies),...items(page)],next_after:page.next_after};}
  }catch(error){if(state.routePolicy===draft)draft.storageError=error.message;}
  finally{if(state.routePolicy===draft){draft.storageBusy=false;renderStoredRoutePolicies();}}
}
function downloadRoutePreferences() {
  let preferences;
  try{preferences=routePreferences(readRoutePolicy(state.routePolicy.text));}catch(error){routeStorageError(error.message);return;}
  const url=URL.createObjectURL(new Blob([pretty(preferences)+"\n"],{type:"application/json"})),anchor=document.createElement("a");
  anchor.href=url;anchor.download="sovite-route-preferences.json";anchor.click();setTimeout(()=>URL.revokeObjectURL(url),5000);
}
