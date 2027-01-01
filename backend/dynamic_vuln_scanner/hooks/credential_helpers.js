// Only booleans leave the process. Short secrets are too ambiguous to report.
function credentialMatches(text) {
  text = String(text);
  function matches(value) {
    if (!value || value.length < 4) return false;
    var forms = [value, encodeURIComponent(value),
      encodeURIComponent(value).replace(/%20/g, "+")];
    return forms.some(function (form) { return text.indexOf(form) !== -1; });
  }
  return { password_matched: matches(__testCredentials.password),
           username_matched: matches(__testCredentials.username) };
}
