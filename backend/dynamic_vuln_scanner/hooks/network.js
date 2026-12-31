// Passive network observation. Records only scheme, host and port,
// never paths, query strings, headers or bodies.

function urlParts(text) {
  var match = /^(https?|wss?):\/\/(?:[^\/?#@]*@)?(\[[^\]]+\]|[^\/?#:]+)(?::(\d+))?/i.exec(String(text));
  if (!match) {
    return null;
  }
  return {
    scheme: match[1].toLowerCase(),
    host: match[2].toLowerCase(),
    port: match[3] ? parseInt(match[3], 10) : null
  };
}

function fromJavaUrl(args, self) {
  return urlParts(self.toString());
}

observe("network", "java.net.URL", "openConnection", [], fromJavaUrl);
observe("network", "java.net.URL", "openConnection", ["java.net.Proxy"], fromJavaUrl);

// OkHttp: newCall covers both execute() and enqueue().
observe("network", "okhttp3.OkHttpClient", "newCall", ["okhttp3.Request"], function (args) {
  var parts = urlParts(args[0].url().toString());
  if (parts) {
    parts.method = String(args[0].method());
  }
  return parts;
});

observe("network", "android.webkit.WebView", "loadUrl", ["java.lang.String"], function (args) {
  return urlParts(args[0]);
});