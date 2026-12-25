# JS Recon Burp Extension (Jython)

This is a Burp Suite extension that ports the JS Recon Tool into Burp as a
passive JavaScript reconnaissance panel.

## Install (works fully offline)

Everything needed ships in this folder, including the Jython runtime
(`jython-standalone-2.7.4.jar`, official build, SHA-1
`df61c8c28ce458bc84d92a12aaaf20b15dbc55db`). No internet is required.
See [OFFLINE_INSTALL.txt](OFFLINE_INSTALL.txt) for details.

1. Open Burp Suite -> `Settings` -> `Extensions` -> `Python environment`
   (older Burp: `Extender` -> `Options`).
2. Set the Jython standalone JAR to `burp/jython-standalone-2.7.4.jar`.
3. Go to `Extender` -> `Extensions` -> `Add`.
4. Set `Extension type` to **Python**.
5. Select `burp/js_recon_burp.py`.
6. A new top-level tab named **JS Recon** appears.

## Use

1. Browse an authorized target through Burp Proxy. Any JavaScript response is
   captured and analyzed automatically when `Passive capture` is enabled.
2. Use the JS Recon tab:
   - **JS Files**: captured JavaScript resources, with a narrative summary.
   - **Endpoints**: URL/path candidates found in string/template literals, each
     resolved to a full absolute URL against the JS file's own origin.
   - **Secrets**: credential candidates shown in **full** (not redacted) so you
     can verify and demonstrate the exposure.
   - **DOM XSS**: sink findings reached by a client-controllable source, with
     severity and taint hints. By default only source-reachable (HIGH) findings
     are shown; tick **Low-confidence sinks** to also see untainted sink usage
     (plain eval/Function, element .src/.href writes, static innerHTML, etc.).
   - **Log**: extension activity.
   - **Find**: type text and press Enter/Find to filter every table to matching
     rows; empty the box and Find again to show everything.
3. Right-click any request/response in Proxy, HTTP history, Repeater, or
   Intruder and choose **Send to JS Recon** to analyze it immediately.
4. Click **Enumerate scope JS** to discover every in-scope JavaScript file:
   it analyzes JS already in Burp's site map, harvests `<script src>` and
   preload references from in-scope HTML, and actively fetches (through Burp)
   any in-scope JS not yet seen. In-scope hosts only.
5. Use toolbar controls to filter by host, search captured text, clear data, or
   export findings to CSV/HTML.
6. For DOM-XSS findings, select a finding and use **Fire in browser** or
   **Fire + capture PoC**. With **Auto-fire (no prompts)** ticked, URL and
   postMessage/window.name PoCs fire immediately (cookie/storage still need a
   same-origin console snippet, a browser limitation). Authorization comes from
   Burp's **Target scope**: hosts you add to scope are authorized
   automatically; out-of-scope hosts are never fetched or fired at.

By default only in-scope traffic is captured (**In-scope only** is ticked);
untick it to analyze all JavaScript seen by the proxy.

## Offline self-test

```bash
sh burp/run_selftest.sh
```

Runs the extension in the bundled Jython against a mock Burp API (needs only
Java). Every line should start with `[OK]`.

## Notes

- Passive capture and analysis do not modify traffic. Two actions reach the
  target and are gated on Burp Target scope: **Enumerate scope JS** (fetches
  in-scope JS through Burp) and **Fire** (opens a PoC URL/harness in a browser).
- DOM XSS defaults to high-confidence (source-reachable) findings to avoid
  false positives on library code; untainted sink usage is behind the
  **Low-confidence sinks** toggle.
- Burp's Target scope is used as the authorization signal. Only add hosts
  you have permission to test; scope is not proof of authorization.
