# ScamShield

ScamShield is a responsive web application with a static frontend (`index.html`, `style.css`, `script.js`), a Flask JSON API and SQLite by default (or MySQL 8+ when configured). It includes transparent message and URL checks, TrustCheck company/offer/seller/social-ad/job indicators, user scam reports, awareness articles, a cybersecurity quiz, user accounts and administrator moderation.

Rule-based checks are educational indicators and never guarantee safety. Raw message, URL and company-check inputs are not stored in check history. Scam reports explicitly submitted by signed-in users are saved for authorized review. Do not enter passwords, one-time codes, recovery phrases or banking PINs.

TrustCheck never fetches a submitted product URL, follows redirects, scrapes product pages, or invents missing product/seller data. For recognized marketplaces, the availability check makes a cached HTTPS `HEAD /` request to that marketplace's fixed official homepage only; DNS results are checked for public addresses and redirects are not followed. Optional Amazon product and current-offer facts use the official Creators API when configured. Amazon PA-API 5 is deprecated; use Creators API credentials from an enrolled Associates account. Amazon does not provide historical prices, coupon-code validity or seller ratings through the fields used here. Other marketplace API data, historical prices and cross-marketplace comparisons remain `Not connected` until an authorized source is configured. Seller display names returned by a marketplace do not prove legal identity.

Optional SEC issuer and employee facts use fixed SEC endpoints; configure a descriptive SEC User-Agent with a real contact email to enable that lookup:

```powershell
$env:TRUSTCHECK_SEC_USER_AGENT = "ScamShield/1.0 contact your-real-email@your-domain.com"
```

Replace the example contact with an address you control. Without this setting, SEC data and employee counts are reported as unavailable. SEC issuer matches are not proof of legal registration or company safety. SEC employee facts may not represent worldwide totals; country counts, LinkedIn counts, vacancies, headquarters and office locations remain unavailable unless a source explicitly provides them. Screenshot OCR and QR decoding run locally in the browser. Images are not uploaded or persisted; only text explicitly submitted by the user is sent for analysis. OCR requires an internet connection to load the browser library and language data.

To enable current Amazon product/offer lookups, obtain Amazon Creators API access through the official [Amazon Associates Creators API](https://affiliate-program.amazon.in/creatorsapi/docs/en-us/introduction). Set these server-side environment variables in the Flask terminal (do not put them in `index.html`, JavaScript, or source control):

```powershell
$env:TRUSTCHECK_AMAZON_CREATORS_CLIENT_ID = "your-client-id"
$env:TRUSTCHECK_AMAZON_CREATORS_CLIENT_SECRET = "your-client-secret"
$env:TRUSTCHECK_AMAZON_CREATORS_PARTNER_TAG = "your-marketplace-partner-tag"
```

Amazon product lookups require a supported ASIN in the submitted Amazon product URL. The API reports current listing/offer data only when Amazon returns it; saving-basis prices are not historical prices. Seller ratings/review counts and coupon-code validity are not confirmed by this integration. The official [Flipkart Affiliate API overview](https://affiliate.flipkart.com/tools/affiliate-tools-info) describes beta affiliate APIs, but this project has no approved Flipkart API connection; Flipkart, Myntra and Meesho offer details therefore remain explicitly unverified.

## Requirements

- Python 3.10 or later
- Python 3.10 or later
- SQLite for local use, or MySQL 8+ and an application database user for deployment

## Install

From the project directory in PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Set a unique secret and choose a database. `.env.example` documents the variables; Flask does not load `.env` automatically, so set them in the current PowerShell session:

```powershell
$env:SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
$env:DATABASE_URL = "sqlite:///scamshield.db"
```

SQLite is ready without a database server. For MySQL, first create a database and restricted application user, then set the connection URI:

```sql
CREATE DATABASE scamshield CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'scamshield_user'@'localhost' IDENTIFIED BY 'use-a-unique-long-password';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES
  ON scamshield.* TO 'scamshield_user'@'localhost';
```

```powershell
$env:DATABASE_URL = "mysql+pymysql://scamshield_user:URL_ENCODED_PASSWORD@127.0.0.1:3306/scamshield?charset=utf8mb4"
```

If you prefer manual DDL creation, run `schema.sql` with the MySQL client, then set `DATABASE_URL`. `flask init-db` creates missing tables and seeds only missing awareness/quiz entries; it does not migrate existing tables or delete existing records. Back up the database before applying schema changes. Store production credentials in a secret manager, not source control. Set `$env:COOKIE_SECURE = "true"` when the app is served over HTTPS.

## Initialize and create an administrator

```powershell
python -m flask --app run.py init-db
python -m flask --app run.py create-admin --email admin@example.com
```

The admin command prompts for a name and can securely generate a strong one-time password, which it prints once. Save it in a password manager. It does not create a hard-coded default account or password. An existing administrator can receive a new generated password with:

```powershell
python -m flask --app run.py reset-admin-password --email admin@example.com
```

## Run both servers

The browser UI is designed to run on Live Server at `http://127.0.0.1:5500`; Flask runs separately at `http://127.0.0.1:5000` and provides the JSON API.

The Amazon Creators API settings must be set in the Flask server's environment before starting/restarting Flask. The browser never receives these credentials. Product lookups and seller display names are only sourced from Amazon for submitted Amazon product URLs containing a supported ASIN; other marketplace API fields remain `Not connected` unless a separately approved integration is added.

In the first PowerShell terminal, configure and initialize Flask, then start the backend:

```powershell
$env:SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
$env:DATABASE_URL = "sqlite:///scamshield.db"
python -m flask --app run.py init-db
python run.py
```

For MySQL, set `DATABASE_URL` to the MySQL URI in the database setup section before initializing the database.

In VS Code, install/enable the Live Server extension, right-click the project-root `index.html`, choose **Open with Live Server**, and use [http://127.0.0.1:5500](http://127.0.0.1:5500). Keep the browser hostname as `127.0.0.1` for both servers so session cookies are shared correctly. The frontend calls the Flask API at `http://127.0.0.1:5000/api`; allowed development origins are configured with `CORS_ORIGINS`.

The project root contains the only browser entry page and its stylesheet/script. Flask page aliases also serve that same file; the `/dashboard` page requires a signed-in account, `/admin` requires an administrator, and protected data and write operations are enforced by the API.

## API routes

- `GET /api/csrf`, `GET /api/me`
- `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`
- `POST /api/message-check`, `POST /api/url-check`
- `POST /api/trustcheck/company`, `/offer`, `/discount`, `/website`, `/seller`, `/social-ad`, `/job-offer`
- `GET /api/awareness`, `GET /api/quiz`, `POST /api/quiz`
- `GET /api/stats`, `GET /api/dashboard`, `GET /api/quiz/history`
- `POST /api/reports`, `GET /api/reports`
- `GET /api/admin`, report/user moderation, and CRUD at `/api/admin/articles` and `/api/admin/quiz`

Write requests require the CSRF token returned by `/api/csrf` in the `X-CSRFToken` header and a session cookie.

## Test

Run the test suite:

```powershell
python -m pytest
```

## Project structure

```text
ScamShield/
├── index.html
├── style.css
├── script.js
├── favicon.svg
├── run.py
├── requirements.txt
├── schema.sql
├── README.md
├── .env.example
├── scamshield/
│   ├── __init__.py
│   ├── api.py
│   ├── auth.py
│   ├── detection.py
│   ├── extensions.py
│   ├── models.py
│   ├── routes.py
│   ├── trustcheck.py
└── tests/
    ├── conftest.py
    └── test_app.py
```

## Included features

- Home and About pages with responsive navigation and mobile layouts.
- Message checker with a bounded 0–100 rule score, risk band, matched signals, explanation and safety steps.
- URL checker with strict URL parsing and indicators for HTTP, shorteners, IP hosts, lookalike brand terms, punycode, uncommon ports and other visible patterns. The URL is never fetched.
- TrustCheck company and employee page, including optional SEC issuer matching and sourced employee facts; unavailable worldwide, country, jobs, office and location data are clearly labeled.
- TrustCheck company, shopping offer, website, discount, marketplace seller, social-ad and job-offer indicators; optional Amazon Creators API product/current-offer lookup, safe official-marketplace homepage availability checks, and source links. Unavailable history, cross-marketplace prices, coupon validity, seller ratings and unconfigured marketplace APIs are labeled rather than guessed.
- Browser-local OCR for screenshots (message checks, ads and user reports), local QR decoding that never auto-opens destinations, and English/Hindi/Telugu rule-based message analysis.
- User and administrator dashboards show counts from the existing SQLite/MySQL records. Per-user and administrator verification history stores only check type, risk score/level and timestamp—never the submitted message, URL or screenshot. Employee facts are part of the company-verification flow and are not represented as a separate check type.
- Admin analytics and charts, report moderation, account activation, awareness article CRUD and quiz question CRUD.
- A portfolio page documenting the problem, objectives, technologies, architecture, data model, detection workflow and possible future integrations, with controls to capture/download local screenshots of the homepage and TrustCheck view. No screenshot is uploaded.
- Awareness center, server-scored five-question quiz and explanation for every answer.
- Password-hashed registration/login, an authenticated account dashboard with verification history and profile details, and authenticated scam reporting.
- Role-protected administrator dashboard with aggregate check analytics, recent activity, report moderation, and controls for enabling/disabling non-admin accounts.
- SQLAlchemy persistence, MySQL/PyMySQL configuration, SQLite local fallback, CSRF protection, origin-scoped CORS, secure cookie options, security headers and role checks.
- Reports are private to the submitting user and authorized admins; scan contents are not stored.
The app uses parameterized SQL through SQLAlchemy; schema definitions are in `scamshield/models.py` and `schema.sql`.

## Try TrustCheck

Open **TrustCheck** from the navigation or homepage. Example checks:

- **Company & employee verification:** `Apple Inc.` with no website. With `TRUSTCHECK_SEC_USER_AGENT` configured, the app may find the exact SEC issuer entry and reported employee facts; other company, country, hiring and office details remain unavailable unless sourced.
- **Shopping offer:** `https://www.amazon.in/dp/example?next=https%3A%2F%2Fother.example` and optional payment text such as “send payment to a personal UPI before delivery.” The URL is parsed only and never opened.
- **Discount:** product `Example phone`, original price `1000`, discounted price `200`. The result calculates 80%; that percentage alone is not a fraud verdict.
- **Website:** `https://paypal-login.example` to see spelling/brand warning indicators. It is not visited.
- **Seller:** seller `Example Store` and a marketplace listing URL. Ratings and reviews should show as unavailable rather than guessed.
- **Social advertisement:** choose Instagram, Facebook or WhatsApp, enter text such as `Limited time, free prize—act now`, optionally enter a link or extract screenshot text locally in the browser before submitting it.
- **Multilingual message check:** choose Hindi or Telugu and submit a message containing an indicator; explanations and recommendations use the selected language. Rule coverage is limited and is not a translation service.
- **QR check:** select a PNG/JPEG/WebP image up to 4 MB, decode it locally, review the output, and choose **Check decoded URL** only if appropriate. No destination is opened.
- **Job offer:** enter an offer message such as `Pay a registration fee to guarantee this job`, optionally add the company name and job URL; employer identity remains unverified.
- **Dashboard and admin:** create an account to see private check activity and quiz attempts. Create an admin with the CLI command above to manage reports, users, articles and quiz questions.

All results are rule-based and should be confirmed through official sources. Never paste passwords, OTPs, UPI PINs or banking credentials.
