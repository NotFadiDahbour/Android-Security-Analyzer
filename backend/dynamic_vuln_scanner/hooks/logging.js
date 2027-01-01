// Capture only successful logging calls containing the supplied test password.
function loggedPassword(args, self, result) {
  if (Number(result) <= 0 || args[1] === null) return null;
  var matches = credentialMatches(args[1]);
  if (!matches.password_matched) return null;
  matches.evidence = "Supplied test password matched; message and tag omitted";
  return matches;
}
["v", "d", "i", "w", "e"].forEach(function (method) {
  observe("logging", "android.util.Log", method,
    ["java.lang.String", "java.lang.String"], loggedPassword);
  observe("logging", "android.util.Log", method,
    ["java.lang.String", "java.lang.String", "java.lang.Throwable"], loggedPassword);
});
observe("logging", "android.util.Log", "println",
  ["int", "java.lang.String", "java.lang.String"], function (args, self, result) {
    return loggedPassword([args[1], args[2]], self, result);
  });
