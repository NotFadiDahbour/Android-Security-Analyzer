// Legacy Apache HTTP client: inspect after doSendRequest successfully returns.
// Read only bounded, known in-memory entities via a fresh content stream.
observe("network", "org.apache.http.protocol.HttpRequestExecutor", "doSendRequest",
  ["org.apache.http.HttpRequest", "org.apache.http.HttpClientConnection", "org.apache.http.protocol.HttpContext"],
  function (args, self, result) {
    var connection = Java.cast(args[1], Java.use("org.apache.http.conn.ManagedClientConnection"));
    if (connection.isSecure()) return null;
    var request = args[0];
    var matches = credentialMatches(request.getRequestLine().getUri());
    var headers = request.getAllHeaders();
    for (var i = 0; i < headers.length; i++) {
      var headerMatch = credentialMatches(headers[i].getValue());
      matches.password_matched = matches.password_matched || headerMatch.password_matched;
      matches.username_matched = matches.username_matched || headerMatch.username_matched;
    }
    // A non-null early response can mean the server rejected the body before send.
    if (result === null) {
      try {
        var entity = Java.cast(request, Java.use("org.apache.http.HttpEntityEnclosingRequest")).getEntity();
        if (entity !== null && entity.isRepeatable() && entity.getContentLength() >= 0 && entity.getContentLength() <= 65536) {
          var kind = String(entity.getClass().getName());
          if (["org.apache.http.client.entity.UrlEncodedFormEntity", "org.apache.http.entity.StringEntity",
               "org.apache.http.entity.ByteArrayEntity"].indexOf(kind) !== -1) {
            var stream = entity.getContent();
            try {
              var bytes = [];
              for (var n = 0; n <= 65536; n++) {
                var value = stream.read();
                if (value === -1) break;
                bytes.push(value > 127 ? value - 256 : value);
              }
              if (bytes.length <= 65536) {
                var body = Java.use("java.lang.String").$new(Java.array("byte", bytes), "UTF-8");
                var bodyMatch = credentialMatches(body);
                matches.password_matched = matches.password_matched || bodyMatch.password_matched;
                matches.username_matched = matches.username_matched || bodyMatch.username_matched;
              }
            } finally { stream.close(); }
          }
        }
      } catch (e) { /* Unsupported bodies remain uninspected. */ }
    }
    matches.scheme = "http";
    matches.request_sent = true;
    matches.evidence = "Request sent over non-TLS connection; content omitted";
    return matches;
  });
