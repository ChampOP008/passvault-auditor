<div align="center">

# 🔐 PassVault Enterprise

**Password Strength, Shannon Entropy, Breach Dictionary & Compliance Policy Auditor**

[![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://react.dev/)
[![Web Crypto](https://img.shields.io/badge/Web_Crypto-CSPRNG-10B981?style=for-the-badge)](#)
[![Netlify Ready](https://img.shields.io/badge/Netlify-Ready-00C7B7?style=for-the-badge&logo=netlify&logoColor=white)](https://www.netlify.com/)

</div>

---

## 🎯 Features
- **Entropy & Crack-Time Modeling**: Calculates pool-based Shannon entropy bits and GPU brute-force time-to-crack estimates (`10B guesses/sec`).
- **Compliance Presets**: Validate passwords against **SOC2 Enterprise**, **PCI-DSS 4.0**, or **NIST 800-63B** standards.
- **Breach & Pattern Detection**: Flags common breached passwords, keyboard sequences (`qwerty`, `12345`), and repeating characters.
- **CSPRNG Generator**: Generate cryptographic 16-character passwords or 4-word passphrases using `crypto.getRandomValues`.

## 💻 Run Locally
```bash
git clone https://github.com/ChampOP008/passvault-auditor.git
cd passvault-auditor
npm install
npm run dev
```

## 👤 Author
**Abhay Dinesh Naik** — [github.com/ChampOP008](https://github.com/ChampOP008) · `nabhay858@gmail.com`
