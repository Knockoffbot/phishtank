<h1 align="center">PhishTank</h1>

<p align="center">
  Independent browser extensions that help flag suspicious links and Gmail messages
  using local rules, machine-learning models, and optional VirusTotal lookups.
</p>

<p align="center">
  <img src="https://img.shields.io/github/license/Knockoffbot/phishtank?style=for-the-badge" alt="MIT License">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Browser-Chrome%20MV3-blue?style=flat-square" alt="Chrome Manifest V3">
  <img src="https://img.shields.io/badge/Analysis-On--device-success?style=flat-square" alt="On-device analysis">
  <img src="https://img.shields.io/badge/Optional%20lookups-VirusTotal-394EFF?style=flat-square" alt="Optional VirusTotal lookups">
</p>

---

> 📄 **Technical report:** [Open the PhishTank browser extensions research report (PDF)](Technical-Research-Report.pdf)

> **Independent project:** This repository is not affiliated with or endorsed by the PhishTank service. Detection results are estimates, not guarantees. Always use caution with unexpected links and messages.

## What it includes

| Extension | What it checks | Where to load it |
|---|---|---|
| **Gmail PhishGuard** | Analyzes open Gmail messages and highlights suspicious signals with an explainable risk score. | `mail-detector-files/` |
| **URL Phishing Detector** | Checks the current HTTP or HTTPS tab when you open the extension. | `url-detection/url-phish-ext/extension/` |

Both extensions use bundled rules and machine-learning models. VirusTotal lookups are optional and require your own API key.

## Install in Chrome

1. Download or clone this repository.
2. Open `chrome://extensions` and turn on **Developer mode**.
3. Select **Load unpacked** and choose `mail-detector-files/` to install the Gmail extension.
4. Select **Load unpacked** again and choose `url-detection/url-phish-ext/extension/` to install the URL checker.
5. Pin either extension from Chrome's Extensions menu if you want quick access.

The Gmail extension runs on `mail.google.com`. The URL checker runs when you open it from the toolbar on an HTTP or HTTPS page.

## Optional VirusTotal setup

Each extension can use a VirusTotal API key to look up URLs:

1. Open the extension's **Settings** page.
2. Paste your own API key and save it.
3. Remove the key from the same page to disable external lookups.

The key is stored in that extension's local browser storage; it is not included in this repository. VirusTotal is optional—the local checks work without an API key.

## Privacy

- Message and URL risk analysis runs locally in the browser.
- With VirusTotal enabled, the URL checker sends the current page URL as a lookup. The Gmail extension may send up to two selected, unfamiliar message links per email as lookups.
- These are lookups, not scan submissions. VirusTotal's own handling and retention terms apply; avoid checking sensitive, private, or one-time URLs if you do not want them shared with that service.
- The extensions do not need or request permission to submit passwords or other form credentials.

## Models and training

Pre-trained model files are included, so the extensions can be loaded without installing Python packages. Training scripts are provided under `mail-detector-files/` and `url-detection/url-phish-ext/training/`.

To run the training scripts, install Python 3 and the optional dependencies:

```bash
python -m pip install numpy pandas scikit-learn
```

Email training data should contain `text` and `label` columns; URL training data should contain `url` and `label` columns. Labels use `1` for phishing and `0` for legitimate. The original bulk email and URL datasets are not included in this repository; use appropriately sourced and licensed data.

## Project layout

| Path | Purpose |
|---|---|
| `mail-detector-files/` | Gmail extension, email model, and email training scripts |
| `url-detection/url-phish-ext/extension/` | URL-checking extension and its bundled model |
| `url-detection/url-phish-ext/training/` | Dataset preparation and URL model training scripts |

Local virtual environments, raw training datasets, backup snapshots, and the research-report PDF are excluded from GitHub. They remain in your local project folder.

## License

Original project materials are licensed under the [MIT License](LICENSE). Third-party software, model assets, and datasets may have separate terms; those terms apply to the relevant materials.
