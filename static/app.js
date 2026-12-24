// Shared front-end logic for the toolkit.

// Collect all named inputs in a form and POST them to an endpoint,
// then show the JSON result in the target <pre>.
async function runTool(endpoint, formId, outId) {
  const form = document.getElementById(formId);
  const out = document.getElementById(outId);
  out.textContent = "Running…";
  out.classList.remove("out-error", "out-ok");
  try {
    const body = new URLSearchParams(new FormData(form));
    const res = await fetch(endpoint, { method: "POST", body });
    const json = await res.json();
    out.textContent = JSON.stringify(json, null, 2);
    out.classList.add(json.error ? "out-error" : "out-ok");
  } catch (e) {
    out.textContent = "Error: " + e;
    out.classList.add("out-error");
  }
}
