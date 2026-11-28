##**PoisonGuard: Automated Framework for Detecting and Preventing Data Poisoning and Backdoor Attacks in Machine Learning Models**

PoisonGuard is a security framework and interactive application designed to detect, mitigate, and defend against data poisoning and backdoor attacks across machine learning training and evaluation workflows.
Core Modules & Views
Based on the application structure (src/components/views/), the platform includes dedicated modules for:
• Overview (OverviewView.tsx): High-level summary of framework security posture and pipeline status.
• Data Sanitization (DataSanitizationView.tsx): Detection and filtering of anomalous or poisoned training samples.
• Backdoor Detection (BackdoorDetectionView.tsx): Identification of hidden triggers and backdoor behaviors in models.
• Robust Training (RobustTrainingView.tsx): Training workflows resilient to poisoning and adversarial manipulation.
• Runtime Monitoring (RuntimeMonitoringView.tsx): Ongoing observation and anomaly detection during model execution.
• Red-Team Attack Lab (RedTeamLabView.tsx): Simulated adversarial and poisoning attack scenarios for testing defenses.
• Incident Response (IncidentResponseView.tsx): Workflows for responding to detected poisoning or backdoor events.
• Privacy Audit (PrivacyAuditView.tsx): Auditing privacy and membership/data exposure risks.
• Dataset Watermarking (DatasetWatermarkView.tsx): Embedding and verifying dataset watermarks for provenance and integrity.
• Compliance Gate (ComplianceGateView.tsx): Verification and policy checks before model promotion or deployment.
• Split Comparison (SplitComparisonSection.tsx): Side-by-side comparison of dataset splits, metrics, or defense outcomes.

**Project Structure**

poisonguard/
├── index.html
├── metadata.json
├── package.json
├── bun.lock
├── tsconfig.json
├── vite.config.ts
├── server.ts
├── .env.example
├── .gitignore
├── README.md
├── public/
│   └── assets/
│       └── aistudio/
└── src/
    ├── App.tsx
    ├── main.tsx
    ├── index.css
    ├── assets/
    │   └── images/
    ├── components/
    │   ├── ImageWithFallback.tsx
    │   ├── LoginPage.tsx
    │   ├── Sidebar.tsx
    │   ├── StackTimelineModal.tsx
    │   ├── TopBar.tsx
    │   └── views/
    ├── data/
    │   └── frameworkData.ts
    └── types/
        └── poisonguard.ts

**Getting Started

1. Extract the archive and navigate into the project directory.
2. Configure environment variables: Copy .env.example to .env and fill in any required environment values.
3. Install dependencies: Use bun install (a bun.lock lockfile is included) or inspect package.json for scripts and packages.
4. Run the application: Start the server/development workflow defined in package.json and server.ts.

## Run Locally

**Prerequisites:**  Node.js


1. Install dependencies:
   `npm install`
2. Set the `GEMINI_API_KEY` in [.env.local](.env.local) to your Gemini API key
3. Run the app:
   `npm run dev`
