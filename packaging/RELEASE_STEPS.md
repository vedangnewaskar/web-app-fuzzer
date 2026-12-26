# Publish participant downloads + connect the free cloud coordinator

## One-time setup
1. Push this repository to `https://github.com/vedangnewaskar/web-app-fuzzer`.
2. Create a free Neon Postgres project (1 GB per project, 100 compute-hours/month, 5 GB transfer; it scales to zero when idle). Copy its pooled or direct Postgres connection string.
3. In Render, create a new Blueprint from this repository and use `render.yaml`. Set `DATABASE_URL` to the Neon connection string. The free Render web service sleeps after 15 minutes idle and cold-starts on the next request; expect about a minute of wake-up delay. Render's free local disk is ephemeral, so Neon is used for durable contribution history.
4. After Render deploys, open `https://YOUR-RENDER-SERVICE.onrender.com/api/health` and confirm `storage` says `postgres`.
5. In GitHub repo **Settings → Secrets and variables → Actions → Variables**, add `FUZZER_FL_SERVER` with the Render HTTPS URL. Future participant builds embed this cloud URL.
6. Deploy `download-site/` to Vercel as a static site. Set the project root to `download-site`. The page links to the latest GitHub Release assets.

## Build and publish Mac + Windows downloads
1. Push a version tag, e.g. `git tag v0.1.0 && git push origin v0.1.0`.
2. GitHub Actions builds a native macOS `.dmg`, Windows one-file `.exe`, and Chrome extension ZIP using native OS runners.
3. The workflow publishes those files as GitHub Release assets. Vercel's download buttons point at the latest release.
4. These research binaries are unsigned. macOS Gatekeeper and Windows SmartScreen may warn. Apple notarization / Windows code signing require paid signing credentials.

## Chrome extension easy install
Chrome blocks silent extension installation on ordinary unmanaged user profiles. The one-time owner action is to publish `browser-extension/` to the Chrome Web Store (developer account has a one-time registration fee). After review, replace the extension-install instructions/URL on the download page with the Store listing. Participants then click Install and accept Chrome's own permission prompt. Until publication, they can load the extension ZIP manually in Chrome Developer Mode.

## Cloud data boundary and limitations
Participant agents send only per-device summary frequencies for HTTP status buckets and normalized URL path depth, plus display name, device ID, and sample count. Raw URLs, hostnames, response bodies, cookies, credentials, form values, and query strings are not sent to cloud by the current FL sync path. Cloud contribution history is stored in Neon Postgres; dashboard shows participant name, last contribution, sample count, and aggregated model statistics.

This is a research prototype with open update enrollment. Anyone who knows the endpoint could submit fake summaries. Do not treat the current dashboard as verified participant identity or expose it as a trusted production service. Add a private study token / enrollment control before expanding beyond trusted research participants. Render free services can sleep, restart, and have usage limits; Neon free storage/compute/transfer limits apply.
