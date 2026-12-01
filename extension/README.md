# ExposureX Guard (Chrome / Edge / Brave)
Warns before a page opens when its link matches suspicious patterns (raw IP address, '@' trick, look-alike characters, or several weaker signs together).
It is rule-based and runs locally. It cannot confirm a site is dangerous or safe.

## Install (free, no store needed)
1. Open `chrome://extensions` (Edge: `edge://extensions`).
2. Turn on **Developer mode**.
3. Click **Load unpacked** and select this `extension` folder.
4. Test by visiting `http://192.168.1.5/login` (a raw IP address). A warning page should appear.

## Notes
- "Continue anyway" remembers that site (host) so you are not asked again. Clear it by removing and re-adding the extension.
- Firefox needs small manifest changes; Safari is not covered.
