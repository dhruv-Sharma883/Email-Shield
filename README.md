# Email Shield Security & Spam Detection Platform

Enterprise-grade Full-Stack Email Spam, Phishing, and Malicious URL Detection Platform architected with an **Angular Frontend**, **Spring Boot Backend**, **Firebase (Authentication, Cloud Firestore, Cloud Storage)**, and an **Online Multinomial Naive Bayes Machine Learning Classification Engine**.

---

## Technology Stack & Architecture

- **Frontend**: Angular (`angular-frontend/src/app/`)
- **Backend API**: Spring Boot 3 / Java 21 REST Controller (`springboot-backend/src/main/java/com/aegismail/security/`)
- **Cloud & Persistence**: Firebase Authentication (JWT Sessions), Firebase Cloud Firestore (Real-time threat logs, whitelist rules, URL risk scans), and Firebase Cloud Storage (Encrypted forensic report archival)
- **Machine Learning Classification Engine**: Online Multinomial Naive Bayes Classifier with Laplace (add-1) smoothing, interactive user-feedback training (`Is this email really Spam or Not Spam?`), calibrated `0–100` Threat Risk Score, and URL phishing risk inspection.

---

## Core Modules & Project Synopsis Architecture

1. **Authentication & Session Security (`angular-frontend/`, `src/components/AuthView.tsx`, `src/lib/firebase.ts`)**:
   - Email & password registration and login with Firebase Authentication & JWT session token verification, plus Google Cloud Identity OAuth and one-click Analyst Demo access.
2. **Machine Learning Email Threat Scanner (`springboot-backend/.../NaiveBayesMlService.java`, `src/utils/spamDetection.ts`)**:
   - Classifies emails as **Not Spam**, **Suspicious**, **Spam**, or **Phishing** with a `0–100%` confidence score, `0–100` Threat Risk Score, risk severity rating, flagged keyword extraction, embedded link risk scanning, and actionable protection recommendations.
   - Includes an interactive **Online Multinomial Naive Bayes User-Feedback Learning Loop** where confirming or correcting an email classification updates Laplace-smoothed token log-odds weights and sender reputation rules in real time.
3. **Interactive Analytics Dashboard (`src/components/DashboardOverview.tsx`)**:
   - **Bar Chart (By Month)** & **Line Chart (By Date)** tracking suspicious, spam, and phishing activity over time.
   - **Pie Chart** displaying proportional classification breakdown.
   - **Frequent Malicious Keywords Table** ranking recurring phishing and spam trigger phrases.
4. **Spam URL & Link Risk Inspector (`src/components/UrlScannerView.tsx`)**:
   - Standalone URL scanner detecting raw IPv4 hosts, unencrypted HTTP links, high-abuse TLDs (`.xyz`, `.top`, `.tk`), URL shorteners, and lookalike brand impersonation.
5. **Trusted Sender Whitelist (`src/components/WhitelistManagerView.tsx`)**:
   - Manage active and paused sender email or domain rules (`@company.com`).
6. **Threat History, Cloud Storage Archival & PDF / CSV / Excel Export (`src/components/ThreatHistoryView.tsx`, `src/utils/reportExport.ts`)**:
   - Search and filter historical logs by classification or month, inspect forensic details and `0–100` Risk Scores, give ML feedback on recorded logs, and export individual or bulk compliance reports in **PDF**, **CSV**, and multi-sheet **Excel (`.xlsx`)** formats with automated archival to **Firebase Cloud Storage**.
