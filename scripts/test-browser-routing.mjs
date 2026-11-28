import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../browser-extension/background.js", import.meta.url), "utf8");
for (const mode of ["smart", "always"]) {
  const config = { mode, mixedHost: "localhost", mixedPort: 9999, rules: [
    { pattern: "local.example.org", action: "direct" },
    { pattern: "*.example.org", action: "proxy" },
    { pattern: "https://other.test/a?b*", action: "proxy" },
    { pattern: "<quoted>", action: "direct" },
  ] };
  let firefox, pac;
  const stored = { myproxyBrowserState: config };
  const runtime = { onMessage: { addListener() {} } };
  vm.runInNewContext(source, { browser: { runtime, storage: { local: { get: async () => stored } },
    proxy: { onRequest: { addListener(fn) { firefox = fn; } }, settings: { set() {} } } } });
  vm.runInNewContext(source, { chrome: { runtime, storage: { local: { get(_, done) { done(stored); } } },
    proxy: { settings: { set({ value }, done) { pac = value.pacScript.data; done(); } } } } });
  await new Promise(resolve => setImmediate(resolve));
  const context = vm.createContext({});
  vm.runInContext(pac, context);
  for (const [host, path, proxy] of [
    ["local.example.org", "/", false], ["WWW.EXAMPLE.ORG.", "/", true],
    ["other.test", "/axb42", true], ["notexample.org", "/", mode === "always"],
  ]) {
    const url = "https://" + host + path;
    assert.equal(firefox({ url, host }).type, proxy ? "http" : "direct", mode + ":" + url);
    assert.equal(context.FindProxyForURL(url, host), proxy ? "PROXY localhost:9999" : "DIRECT");
  }
}
