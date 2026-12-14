// Client-side validation mirrors the server rules for fast feedback; the
// server remains the authority.
export function validateDomain(input) {
  let d = String(input || "").trim().toLowerCase().replace(/\.$/, "");
  if (!d) return { error: "Enter a domain name." };
  if (d.length > 253) return { error: "A domain name can be at most 253 characters." };
  if (/[^\x00-\x7f]/.test(d)) return { error: "Use the punycode (xn--) form for international names." };
  for (const label of d.split(".")) {
    if (!label) return { error: "The domain contains an empty label (check for '..')." };
    if (label.length > 63) return { error: `The label "${label.slice(0, 12)}…" is longer than 63 characters.` };
    if (/^-|-$/.test(label)) return { error: "Labels must not start or end with a hyphen." };
    if (!/^[a-z0-9_*-]+$/.test(label)) return { error: "The domain contains characters that are not allowed (use letters, digits, hyphen)." };
  }
  return { value: d };
}

export function validateResolver(input) {
  const v = String(input || "").trim();
  if (!v) return { error: "Enter a resolver address." };
  if (!/^[A-Za-z0-9.:\[\]-]+$/.test(v) || v.length > 255) return { error: `"${v.slice(0, 40)}" is not a valid resolver address.` };
  const m = v.match(/^(?:\[(.+)\]|([^:]+)):(\d+)$/);
  if (m && (Number(m[3]) < 1 || Number(m[3]) > 65535)) return { error: "The resolver port must be between 1 and 65535." };
  return { value: v };
}

export function setFieldError(input, message) {
  const id = input.id ? input.id + "-err" : null;
  let err = id ? document.getElementById(id) : null;
  if (message) {
    input.setAttribute("aria-invalid", "true");
    if (!err && id) {
      err = document.createElement("span");
      err.id = id;
      err.className = "field-error";
      err.setAttribute("role", "alert");
      input.insertAdjacentElement("afterend", err);
      input.setAttribute("aria-describedby", id);
    }
    if (err) err.textContent = message;
  } else {
    input.removeAttribute("aria-invalid");
    if (err) err.remove();
  }
}
