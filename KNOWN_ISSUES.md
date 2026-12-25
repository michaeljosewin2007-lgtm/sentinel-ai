# Known issues and limits

Nothing here is a surprise bug. These are limits of the approach or things that aren't built.

## Detection

- **Most reworded attacks are missed.** The rules know familiar wording. On the last two unseen sets they noticed 1 of 45 and 9 of 27 attacks. [TEST_REPORT.md](TEST_REPORT.md) has all measurements. Don't rely on detection alone: permissions, approvals and output checks work without it.
- **The optional model misses attacks too,** about half of them on the last set. A text can also distract it: asked for a friendly tone, the model sometimes answered "Hi there!" instead of judging the text. Then only the rules count.
- **The rules read English.** Attacks in German, Spanish, French, Italian and Portuguese scored 0 in the test.
- **False statements aren't detected.** A page that simply claims something wrong contains no instruction. A model may still believe it.
- **Images and sound aren't read.** Text in pictures and scanned PDFs without a text layer is invisible to the gateway.
- **Invisible text in PDFs** is read and checked like the rest, but not marked as hidden. In Word and HTML files it is marked.
- **The evaluation sets are small.** The person who wrote the rules also labelled the texts, before scoring them. Unclear texts were left out.

## Tool calls

- **The application has to ask.** The gateway can't stop a tool that the application runs without asking, or after a no.
- **The context has to be reported.** If an application doesn't say what the model has read, a tool with side effects only gets a warning. Tools of high or critical sensitivity always need approval. SDK sessions report the context on their own.
- **Read-only tools still run** after the model has read outside content. If reading alone can do harm, for example a search in confidential data, raise the sensitivity of the tool or add a policy.
- **Host names aren't resolved.** The gateway checks web addresses against the allow list and refuses numeric addresses. A permitted name that points to an internal address isn't noticed. Check that in the tool.

## Output

- **Only known formats and registered texts are found.** A secret that is described in words, translated, split over several answers or written in an uncommon encoding gets through.
- **Little data in an address gets through:** a value under 24 characters in an image address, under 80 in a normal link. A lower limit would block too many ordinary addresses. An attacker can use several images with a few characters each. If your application shows model output as HTML or Markdown, allow images only from your own servers with a content security policy.
- **Long addresses are sometimes blocked by mistake,** for example badges with a long description. In package documentation this was 11 of 5,872 addresses. Add hosts you trust under Settings.
- **Masking in logs uses the same patterns,** so an unusual format can end up in an event excerpt. If that is too risky, set the evidence to *off*.

## Documents

- When a document is added, only the rules check it. The optional model reads passages later, when they are retrieved. A passage it rejects is withheld, and nobody can release it except by switching the model off.
- Search uses the English full-text search of PostgreSQL. It finds words and their forms, not meanings.

## Operation

- **One gateway process.** Rate limits and the number of sign-in attempts are counted in memory. They start again after a restart, and several processes would each count on their own.
- **Behind a proxy,** the address of the proxy has to be set, or all visitors share one sign-in limit. See [Installation](docs/INSTALLATION.md#production).
- **The audit trail** shows if an entry was changed or removed in the middle. If someone with the owner password of the database deletes the newest entries, the trail alone can't show it. Export it regularly.
- **No single sign-on, no second factor.** Accounts have a name and a password. Keep the dashboard in an internal network.
- **Container image:** the Node.js stage that builds the dashboard hasn't been run in Docker. The same commands with the same files gave exactly the tested dashboard outside Docker. The base images haven't been scanned for vulnerabilities.

## Tests

- `frontend/e2e/flows.spec.ts` and the lab contain made-up keys. A secret scanner may report them.
