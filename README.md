<div align="center">

# 🔐 PassVault Enterprise

**Full-Stack TypeScript Dashboard + Python CLI for Password Strength, Shannon Entropy, Breach Dictionary & Compliance Auditing**

[![Live Demo](https://img.shields.io/badge/Live_Demo-passvault--auditor--abhay.netlify.app-10B981?style=for-the-badge&logo=netlify&logoColor=white)](https://passvault-auditor-abhay.netlify.app)
[![CI](https://img.shields.io/github/actions/workflow/status/ChampOP008/passvault-auditor/ci.yml?branch=main&style=for-the-badge&label=CI_Build)](https://github.com/ChampOP008/passvault-auditor/actions)
![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)
![TailwindCSS](https://img.shields.io/badge/Tailwind_CSS-4-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Multi--Stage-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Compliance](https://img.shields.io/badge/SOC2_|_PCI--DSS_|_NIST_800--63B-10B981?style=for-the-badge)](#)

</div>

---

## 🎯 Overview
PassVault Enterprise pairs a **TypeScript + React** interactive auditing workspace with a zero-dependency **Python 3 CLI & library (`engine/passvault.py`)** and **Docker / Shell** automation helpers for CI/CD credential hygiene checks.

### ✨ Key Capabilities
- **Entropy & GPU Crack-Time Modeling**: Pool-based Shannon entropy bits and brute-force duration estimates (`10B guesses/sec`).
- **Multi-Standard Compliance**: Validate secrets against **SOC2 Enterprise**, **PCI-DSS 4.0**, and **NIST 800-63B** gates.
- **Breach & Pattern Detection**: Flags known leaked passwords, keyboard runs (`qwerty`, `12345`), and repeating sequences.
- **CSPRNG Generator**: Web Crypto API (`crypto.getRandomValues`) in browser & Python `secrets` module in CLI for 16-char passwords and Diceware passphrases.

---

## 🗂️ Architecture
```text
passvault-auditor/
├── src/
│   ├── App.tsx                  # TypeScript React compliance dashboard
│   ├── main.tsx                 # Application mount
│   ├── index.css                # Tailwind v4 + custom cyber grid CSS tokens
│   └── utils/securityEngines.ts # Strictly typed entropy & rules engine
├── engine/
│   ├── __init__.py
│   └── passvault.py             # Python 3 CLI (audit / batch / generate)
├── tests/
│   └── test_passvault.py        # unittest suite for Python engine
├── scripts/
│   └── audit.sh                 # Shell runner for CI & Linux environments
├── Dockerfile                   # Multi-stage Node + Python container build
└── tsconfig.json
```

---

## 💻 Quick Start

### 1. Web Dashboard (TypeScript + React)
```bash
git clone https://github.com/ChampOP008/passvault-auditor.git
cd passvault-auditor
npm install
npm run dev
```

### 2. Python CLI Companion
```bash
# Audit a credential against SOC2 / PCI-DSS / NIST
python3 -m engine.passvault audit "AbhayCloud#2026!" --policy soc2

# Generate a CSPRNG passphrase or run unit tests
python3 -m engine.passvault generate --mode passphrase
python3 -m unittest discover -s tests -v
```

### 3. Docker Container
```bash
docker build -t passvault-auditor .
docker run --rm passvault-auditor audit "P@ssw0rdEnterprise!99" --json
```

---

## 👤 Author
**Abhay Dinesh Naik** — [github.com/ChampOP008](https://github.com/ChampOP008) · `nabhay858@gmail.com`
