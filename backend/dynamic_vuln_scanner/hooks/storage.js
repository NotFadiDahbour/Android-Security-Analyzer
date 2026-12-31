// Passive storage observation. Records names, paths and modes only,
// never stored keys or values.

function nameAndMode(args) {
  return { name: String(args[0]), mode: args[1] };
}

// android.content.Context is abstract, so the concrete class is used.
observe("storage", "android.app.ContextImpl", "getSharedPreferences", ["java.lang.String", "int"], nameAndMode);
observe("storage", "android.app.ContextImpl", "openFileOutput", ["java.lang.String", "int"], nameAndMode);

// The other FileOutputStream path constructors delegate to this one.
observe("storage", "java.io.FileOutputStream", "$init", ["java.io.File", "boolean"], function (args) {
  var path = String(args[0].getAbsolutePath());
  if (path.indexOf("/proc/") === 0 || path.indexOf("/dev/") === 0) {
    return null;
  }
  return { path: path, append: args[1] };
});