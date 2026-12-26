# One-click Chrome extension setup

Chrome intentionally blocks desktop apps from silently installing extensions into a participant's browser. The easy participant flow is:

1. Publish `browser-extension/` to the Chrome Web Store (one-time owner action) and configure its public listing URL in the desktop app's onboarding.
2. First launch opens that listing automatically; participant clicks **Add to Chrome** once and confirms the permission prompt.
3. Extension talks only to the local agent at `127.0.0.1:8765`; collection remains opt-in.

Until the extension is published, load it manually from `browser-extension/` using Chrome's `chrome://extensions` Developer Mode. Do not distribute a fake installer or claim silent installation is possible. For managed institutional Chrome devices, admins can force-install a published extension by policy, but that is not suitable for arbitrary personal laptops.
