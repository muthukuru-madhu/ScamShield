function normalizeApiBase(value) {
  const parsed = new URL(value, window.location.href);
  let path = parsed.pathname.replace(/(?:\/api)+\/?$/, "/api").replace(/\/+$/, "");
  if (!path.endsWith("/api")) {
    path += "/api";
  }
  return `${parsed.origin}${path}`;
}

const API_BASE = normalizeApiBase(document.querySelector('meta[name="scamshield-api"]').content);
const pageNames = ["home", "about", "message", "url", "awareness", "trustcheck", "report", "quiz", "portfolio", "login", "register", "dashboard", "admin"];
const pathPages = {
  "/": "home",
  "/about": "about",
  "/message-checker": "message",
  "/url-checker": "url",
  "/awareness": "awareness",
  "/trustcheck": "trustcheck",
  "/report": "report",
  "/quiz": "quiz",
  "/portfolio": "portfolio",
  "/login": "login",
  "/register": "register",
  "/dashboard": "dashboard",
  "/admin": "admin"
};
let csrfToken = "";
let currentUser = null;
let quizQuestions = [];
let adminArticles = [];
let adminQuestions = [];
const adminCharts = {};

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, function (character) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[character];
  });
}

function showNotice(message, type) {
  const holder = document.getElementById("feedback");
  holder.innerHTML = `<div class="alert alert-${type === "error" ? "danger" : type || "info"} alert-dismissible fade show" role="status">${escapeHtml(message)}<button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button></div>`;
  window.scrollTo({ top: 0, behavior: "smooth" });
}

async function loadCsrfToken() {
  let response;
  try {
    response = await fetch(apiUrl("/csrf"), { credentials: "include" });
  } catch {
    throw new Error("Cannot connect to Flask at http://127.0.0.1:5000 while requesting the CSRF token.");
  }
  const result = await readApiResponse(response);
  if (!result.csrf_token) {
    throw new Error("Flask returned JSON without a CSRF token.");
  }
  csrfToken = result.csrf_token;
}

function apiUrl(path) {
  const route = String(path || "").replace(/^\/+/, "").replace(/^(?:api\/)+/, "").replace(/^api$/, "");
  return route ? `${API_BASE}/${route}` : API_BASE;
}

async function readApiResponse(response) {
  const contentType = response.headers.get("content-type") || "";
  if (!contentType.toLowerCase().includes("application/json")) {
    const requestPath = new URL(response.url, window.location.href).pathname;
    if (response.status === 404) {
      throw new Error(`Flask returned HTTP 404 for ${requestPath}; this API route is not registered in the running process. Restart Flask after backend changes.`);
    }
    throw new Error(`Flask returned HTTP ${response.status} for ${requestPath} without a JSON response.`);
  }
  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error(`Flask returned malformed JSON for ${new URL(response.url, window.location.href).pathname}.`);
  }
  if (!response.ok) {
    if (response.status === 400 && /csrf/i.test(result.error || "")) {
      csrfToken = "";
    }
    throw new Error(result.error || `Flask returned HTTP ${response.status}.`);
  }
  return result;
}

async function api(path, options) {
  const settings = options || {};
  const method = (settings.method || "GET").toUpperCase();
  const headers = new Headers(settings.headers || {});
  headers.set("Accept", "application/json");
  if (settings.body !== undefined && !(settings.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    if (!csrfToken) {
      await loadCsrfToken();
    }
    headers.set("X-CSRFToken", csrfToken);
  }
  let response;
  try {
    response = await fetch(apiUrl(path), {
      ...settings,
      method,
      headers,
      credentials: "include"
    });
  } catch {
    throw new Error("Cannot connect to Flask. Start the backend at http://127.0.0.1:5000 and reopen this page through Live Server.");
  }
  return readApiResponse(response);
}

function viewFromLocation() {
  const hashPage = window.location.hash.slice(1).split("?")[0];
  if (pageNames.includes(hashPage)) {
    return hashPage;
  }
  return pathPages[window.location.pathname] || "home";
}

function navigate(page) {
  if (!pageNames.includes(page)) {
    page = "home";
  }
  if (window.location.hash === `#${page}`) {
    renderPage(page);
  } else {
    window.location.hash = page;
  }
}

function updateNavigation() {
  document.querySelectorAll(".guest-link").forEach((item) => item.classList.toggle("d-none", Boolean(currentUser)));
  document.querySelectorAll(".auth-link").forEach((item) => item.classList.toggle("d-none", !currentUser));
  document.querySelectorAll(".admin-link").forEach((item) => item.classList.toggle("d-none", !currentUser || currentUser.role !== "admin"));
}

async function refreshUser() {
  const result = await api("/me");
  currentUser = result.authenticated ? result.user : null;
  updateNavigation();
}

function renderPage(page) {
  if ((page === "report" || page === "dashboard" || page === "admin") && !currentUser) {
    showNotice("Sign in to access that page.", "info");
    page = "login";
    if (window.location.hash !== "#login") {
      window.location.hash = "login";
    }
  } else if (page === "admin" && currentUser.role !== "admin") {
    showNotice("Administrator access is required.", "error");
    page = "dashboard";
    window.location.hash = "dashboard";
  }
  document.querySelectorAll("[data-view]").forEach((section) => {
    section.hidden = section.dataset.view !== page;
  });
  document.querySelectorAll(".navbar .nav-link").forEach((link) => {
    link.classList.toggle("active", link.getAttribute("href") === `#${page}`);
  });
  const title = page.charAt(0).toUpperCase() + page.slice(1);
  document.title = page === "home" ? "ScamShield — Stay alert. Stay protected." : `${title} · ScamShield`;
  if (page === "awareness") {
    loadAwareness();
  } else if (page === "quiz") {
    loadQuiz();
  } else if (page === "dashboard") {
    loadDashboard();
  } else if (page === "admin") {
    loadAdmin();
  } else if (page === "home") {
    loadHomeStats();
  }
  const nav = document.getElementById("mainNav");
  if (nav.classList.contains("show") && window.bootstrap) {
    window.bootstrap.Collapse.getOrCreateInstance(nav).hide();
  }
}

function renderRecommendations(items) {
  return `<ul class="recommendations">${items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`;
}

function renderScore(result, type) {
  const level = escapeHtml(result.level.toLowerCase());
  const score = Math.max(0, Math.min(100, Number(result.score) || 0));
  const signals = type === "message" ? result.suspicious_words : result.suspicious_patterns;
  const signalMarkup = signals.length
    ? `<div class="signal-list">${signals.map((signal) => `<span>${escapeHtml(signal)}</span>`).join("")}</div>`
    : "<p>No specific warning patterns matched.</p>";
  const urlDetails = type === "url"
    ? `<p class="checked-url mt-3"><i class="fa-solid fa-globe me-2"></i>${escapeHtml(result.url)}</p><div class="https-pill ${result.https ? "https-good" : "https-warning"}"><i class="fa-solid ${result.https ? "fa-lock" : "fa-lock-open"} me-2"></i>${result.https ? "HTTPS connection pattern" : "Not using HTTPS"} — not a legitimacy guarantee</div>`
    : "";
  const messageNotice = type === "message"
    ? '<div class="notice-box"><i class="fa-solid fa-circle-info me-2"></i>A low score does not prove a message is safe. Verify the sender independently.</div>'
    : "";
  return `<div class="result-panel">
    <div class="result-top"><div><span class="eyebrow">RULE-BASED INDICATOR</span><h2 class="mt-2 mb-0">${escapeHtml(result.level)} risk</h2></div><div class="score-ring risk-${level}"><strong>${score}</strong><small>/100</small></div></div>
    <div class="progress risk-progress mt-4" role="progressbar" aria-label="Risk score" aria-valuenow="${score}" aria-valuemin="0" aria-valuemax="100"><div class="progress-bar risk-fill-${level}" data-score="${score}"></div></div>
    ${urlDetails}<h3 class="mt-4">What stood out</h3><p>${escapeHtml(result.explanation)}</p><h3>Matched signals</h3>${signalMarkup}
    <h3 class="mt-4">Safer next steps</h3>${renderRecommendations(result.recommendations)}${messageNotice}
  </div>`;
}

async function loadAwareness() {
  const list = document.getElementById("awareness-list");
  if (list.dataset.loaded === "true") {
    return;
  }
  try {
    const result = await api("/awareness");
    list.innerHTML = result.articles.map((article) => `<div class="col-md-6"><article class="article-card h-100"><div class="article-meta"><span>${escapeHtml(article.category)}</span><i class="fa-solid fa-arrow-up-right-from-square"></i></div><h2>${escapeHtml(article.title)}</h2><p class="article-summary">${escapeHtml(article.summary)}</p><div class="article-body">${escapeHtml(article.body)}</div></article></div>`).join("");
    list.dataset.loaded = "true";
  } catch (error) {
    showNotice(error.message, "error");
  }
}

async function loadHomeStats() {
  const holder = document.getElementById("home-stats");
  if (holder.dataset.loaded === "true") {
    return;
  }
  try {
    const stats = await api("/stats");
    const items = [
      [stats.users, "Registered users"],
      [stats.reports, "Community reports"],
      [stats.message_checks, "Message checks"],
      [stats.url_checks, "URL checks"]
    ];
    holder.innerHTML = items.map(([value, label]) => `<div class="col-6"><div class="mini-stat"><strong>${Number(value).toLocaleString()}</strong><span>${escapeHtml(label)}</span></div></div>`).join("");
    holder.dataset.loaded = "true";
  } catch (error) {
    showNotice(error.message, "error");
  }
}

async function loadQuiz() {
  const holder = document.getElementById("quiz-questions");
  if (holder.dataset.loaded === "true") {
    return;
  }
  try {
    const result = await api("/quiz");
    quizQuestions = result.questions;
    holder.innerHTML = quizQuestions.map((item, index) => `<fieldset class="quiz-question mb-3"><legend><span class="question-number">${String(index + 1).padStart(2, "0")}</span>${escapeHtml(item.question)}</legend>${item.options.map((option, optionIndex) => `<label class="quiz-option"><input class="form-check-input" type="radio" name="q${index}" value="${optionIndex}" ${optionIndex === 0 ? "required" : ""}><span>${escapeHtml(option)}</span></label>`).join("")}</fieldset>`).join("");
    holder.dataset.loaded = "true";
  } catch (error) {
    showNotice(error.message, "error");
  }
}

async function loadDashboard() {
  try {
    const [account, data] = await Promise.all([api("/me"), api("/dashboard")]);
    document.getElementById("dashboard-greeting").textContent = `Good to see you, ${account.user.name}.`;
    const counts = data.counts;
    document.getElementById("dash-total-check-count").textContent = counts.total_checks;
    document.getElementById("dash-report-count").textContent = counts.reports_submitted;
    document.getElementById("dash-message-count").textContent = counts.message_checks;
    document.getElementById("dash-url-count").textContent = counts.url_checks;
    document.getElementById("dash-company-count").textContent = counts.company_checks;
    document.getElementById("dash-employee-count").textContent = counts.employee_checks;
    document.getElementById("dash-website-count").textContent = counts.website_checks;
    document.getElementById("dash-shopping-count").textContent = counts.shopping_checks;
    document.getElementById("dash-highrisk-count").textContent = counts.high_risk;
    document.getElementById("profile-name").textContent = account.user.name;
    document.getElementById("profile-email").textContent = account.user.email;
    document.getElementById("profile-created").textContent = `Member since ${new Date(account.user.created_at).toLocaleDateString()}`;
    document.getElementById("profile-initials").textContent = account.user.name
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((part) => part.charAt(0).toUpperCase())
      .join("");

    const historyTypes = {
      company: ["trust_company"],
      employee: ["trust_company"],
      website: ["trust_website"],
      shopping: ["trust_offer", "trust_discount", "trust_seller"],
      message: ["message"],
      url: ["url"]
    };
    document.querySelectorAll("[data-history-list]").forEach((holder) => {
      const events = data.recent_activity.filter((event) => historyTypes[holder.dataset.historyList].includes(event.type));
      holder.innerHTML = events.length
        ? `<ul class="history-list">${events.map((event) => `<li><span class="history-icon"><i class="fa-solid ${event.type === "message" ? "fa-message" : event.type === "url" || event.type === "trust_website" ? "fa-link" : event.type === "trust_company" ? "fa-building-shield" : "fa-cart-shopping"}"></i></span><span class="history-item-copy"><strong>${escapeHtml(event.summary)}</strong><small>${new Date(event.created_at).toLocaleString()}</small></span><span class="status-badge status-${escapeHtml(event.risk_level.toLowerCase())}">${escapeHtml(event.risk_level)}</span></li>`).join("")}</ul>`
        : '<div class="history-empty">No checks recorded yet.</div>';
    });
    const activity = document.getElementById("recent-activity");
    activity.innerHTML = data.recent_activity.length
      ? `<div class="table-responsive"><table class="table align-middle mb-0"><thead><tr><th>Check</th><th>Result</th><th>Date</th></tr></thead><tbody>${data.recent_activity.map((event) => `<tr><td>${escapeHtml(event.summary)}</td><td><span class="status-badge status-${escapeHtml(event.risk_level.toLowerCase())}">${escapeHtml(event.risk_level)} · ${event.risk_score}/100</span></td><td>${new Date(event.created_at).toLocaleString()}</td></tr>`).join("")}</tbody></table></div>`
      : '<div class="empty-state"><p>No checks have been recorded for this account yet.</p></div>';
    const quizHistory = document.getElementById("quiz-history");
    quizHistory.innerHTML = data.quiz_history.length
      ? `<ul class="data-model-list">${data.quiz_history.map((attempt) => `<li><strong>${attempt.score} / ${attempt.total}</strong><span>${new Date(attempt.created_at).toLocaleDateString()}</span></li>`).join("")}</ul>`
      : '<div class="empty-state"><p>Completed quizzes will appear here.</p></div>';
    const table = document.getElementById("my-reports");
    if (!data.reports.length) {
      table.innerHTML = '<div class="empty-state"><i class="fa-regular fa-folder-open"></i><h3>No reports yet</h3><p>Submitted reports will appear here so you can follow their review status.</p><a href="#report">Report a suspicious incident</a></div>';
      return;
    }
    table.innerHTML = `<div class="table-responsive"><table class="table align-middle mb-0"><thead><tr><th>Report</th><th>Category</th><th>Submitted</th><th>Status</th></tr></thead><tbody>${data.reports.map((report) => `<tr><td>#${report.id}</td><td>${escapeHtml(report.category)}</td><td>${new Date(report.created_at).toLocaleDateString()}</td><td><span class="status-badge status-${escapeHtml(report.status)}">${escapeHtml(report.status)}</span></td></tr>`).join("")}</tbody></table></div>`;
  } catch (error) {
    showNotice(error.message, "error");
  }
}

function renderAdminReports(reports, statuses) {
  if (!reports.length) {
    return '<div class="empty-state"><i class="fa-regular fa-folder-open"></i><p>No reports have been submitted.</p></div>';
  }
  return `<div class="table-responsive"><table class="table align-middle mb-0"><thead><tr><th>Report</th><th>Submitted by</th><th>Category & description</th><th>Contact</th><th>Status</th><th>Actions</th></tr></thead><tbody>${reports.map((report) => `<tr><td>#${report.id}<div class="small text-light-emphasis">${new Date(report.created_at).toLocaleDateString()}</div></td><td>${escapeHtml(report.reporter_name)}</td><td><strong>${escapeHtml(report.category)}</strong><div class="report-description">${escapeHtml(report.description)}</div></td><td>${escapeHtml(report.contact || "—")}</td><td><span class="status-badge status-${escapeHtml(report.status)}">${escapeHtml(report.status)}</span></td><td><div class="admin-actions"><select class="form-select form-select-sm" data-report-status="${report.id}" aria-label="Report status">${statuses.map((status) => `<option value="${escapeHtml(status)}" ${status === report.status ? "selected" : ""}>${escapeHtml(status)}</option>`).join("")}</select><button class="btn btn-sm btn-outline-info" type="button" data-save-report="${report.id}">Save</button><button class="btn btn-sm btn-outline-danger" type="button" data-delete-report="${report.id}" aria-label="Delete report ${report.id}"><i class="fa-solid fa-trash"></i></button></div></td></tr>`).join("")}</tbody></table></div>`;
}

function renderAdminUsers(users) {
  if (!users.length) {
    return '<div class="empty-table">No users found.</div>';
  }
  return `<div class="table-responsive"><table class="table align-middle mb-0"><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Joined</th><th>Access</th><th>Action</th></tr></thead><tbody>${users.map((user) => `<tr><td>${escapeHtml(user.name)}</td><td>${escapeHtml(user.email)}</td><td>${escapeHtml(user.role)}</td><td>${new Date(user.created_at).toLocaleDateString()}</td><td><span class="status-badge ${user.is_active ? "status-resolved" : "status-new"}">${user.is_active ? "Active" : "Disabled"}</span></td><td>${user.role === "user" ? `<button class="btn btn-sm btn-outline-light" type="button" data-toggle-user="${user.id}" data-active="${user.is_active}">${user.is_active ? "Disable" : "Activate"}</button>` : '<span class="text-light-emphasis small">Protected</span>'}</td></tr>`).join("")}</tbody></table></div>`;
}

function renderAdminActivity(events) {
  if (!events.length) {
    return '<div class="history-empty">No verification activity has been recorded yet.</div>';
  }
  return `<div class="table-responsive"><table class="table align-middle mb-0"><thead><tr><th>Check type</th><th>Result</th><th>Date</th></tr></thead><tbody>${events.map((event) => `<tr><td>${escapeHtml(event.summary)}</td><td><span class="status-badge status-${escapeHtml(event.risk_level.toLowerCase())}">${escapeHtml(event.risk_level)} · ${event.risk_score}/100</span></td><td>${new Date(event.created_at).toLocaleString()}</td></tr>`).join("")}</tbody></table></div>`;
}

function trustValue(value) {
  if (value === null || value === undefined || value === "") {
    return "Not publicly available";
  }
  if (Array.isArray(value)) {
    return value.length
      ? value.map((item) => item && typeof item === "object" && "employee_count" in item
        ? `${item.reporting_date || "Date unavailable"}: ${Number(item.employee_count).toLocaleString()} employees (filed ${item.filing_date || "date unavailable"}, ${item.filing_type || "filing type unavailable"})`
        : item && typeof item === "object" ? Object.values(item).join(" · ") : String(item)).join("; ")
      : "Not publicly available";
  }
  if (typeof value === "object") {
    return Object.entries(value).map(([key, item]) => `${key.replaceAll("_", " ")}: ${item}`).join(" · ");
  }
  return String(value);
}

function trustRows(title, data) {
  const rows = [];
  if (data.company) {
    const company = data.company;
    rows.push(
      ["Company record", company.matched_name || company.search_name],
      ["Verification status", data.verification_status],
      ["Official website", company.official_website],
      ["Registration information", company.registration_information],
      ["Company contact information", company.contact_information],
      ["Submitted website status", data.website_check?.website_status || "Not checked"],
      ["Submitted website hostname", data.website_check?.hostname],
      ["Submitted website HTTPS", data.website_check ? (data.website_check.https ? "Yes" : "No") : "Not checked"],
      ["SEC CIK / ticker", [company.cik, company.ticker].filter(Boolean).join(" / ") || "Not publicly available"],
      ["Employees reported", company.employees?.reported_count === null ? company.employees.source : `${Number(company.employees.reported_count).toLocaleString()} (${company.employees.reporting_date || "report date unavailable"})`],
      ["Employee count source", company.employees?.source],
      ["Global employee total", company.employee_count_worldwide],
      ["Employees in India", company.employees_in_india],
      ["Employee count by country", company.employee_count_by_country],
      ["Company size", company.company_size],
      ["Employee growth (up to 5 reported periods)", company.employee_growth_3_to_5_years],
      ["Current job openings", company.current_job_openings],
      ["Headquarters", company.headquarters],
      ["Office locations", company.office_locations]
    );
    if (company.employees?.scope_note) {
      rows.push(["Employee-count scope", company.employees.scope_note]);
    }
    if (Array.isArray(company.employee_growth_3_to_5_years) && company.employee_growth_3_to_5_years.length > 1) {
      const periods = company.employee_growth_3_to_5_years;
      const first = periods[0].employee_count;
      const last = periods[periods.length - 1].employee_count;
      if (first > 0) {
        rows.push(["Observed change over reported periods", `${(((last - first) / first) * 100).toFixed(1)}% (${periods[0].reporting_date} to ${periods[periods.length - 1].reporting_date}); not a forecast`]);
      }
    }
  } else {
    const preferred = {
      "Shopping offer": ["marketplace", "marketplace_domain_status", "marketplace_api_status", "marketplace_api_source", "product_listing_status", "listing_title", "product_name_hint", "product_name_hint_status", "api_current_price", "api_reference_price", "api_discount_percentage", "api_price_source", "api_availability", "api_deal_details", "original_price", "price", "discount_percentage", "price_source", "website_availability", "price_comparison", "cross_marketplace_price_comparison", "historical_price", "seller", "seller_identity", "rating", "review_count", "seller_rating_status", "official_offer_status", "coupon_verification", "api_checked_at", "redirect_check"],
      "Discount check": ["product_name", "original_price", "discounted_price", "discount_percentage", "price_comparison", "fraud_conclusion"],
      "Website check": ["submitted_url", "hostname", "https", "website_status"],
      "Seller check": ["seller_name", "marketplace", "marketplace_domain_status", "marketplace_api_status", "marketplace_seller_name", "rating", "review_count", "seller_identity", "seller_source"],
      "Social advertisement": ["platform", "ad_text_analysis", "screenshot", "offer_confirmation"]
    }[title] || [];
    for (const key of preferred) {
      rows.push([key.replaceAll("_", " "), data[key]]);
    }
  }
  return rows.map(([label, value]) => `<div class="trust-fact"><strong>${escapeHtml(label)}</strong><span>${escapeHtml(trustValue(value))}</span></div>`).join("");
}

function trustedSourceLink(source) {
  if (typeof source !== "string") {
    return "";
  }
  try {
    const parsed = new URL(source);
    const host = parsed.hostname.toLowerCase();
    const officialDomains = [
      "amazon.com", "amazon.in", "amazon.co.uk", "amazon.ca", "amazon.de", "amazon.fr",
      "amazon.it", "amazon.es", "amazon.co.jp", "amazon.com.au", "amazon.com.br",
      "amazon.com.mx", "amazon.sg", "amazon.ae", "amazon.sa", "amazon.nl", "amazon.se",
      "amazon.pl", "amazon.eg", "flipkart.com", "affiliate.flipkart.com", "myntra.com", "meesho.com",
      "affiliate-program.amazon.com", "affiliate-program.amazon.in", "sec.gov", "data.sec.gov"
    ];
    if (parsed.protocol === "https:" && officialDomains.some((domain) => host === domain || host.endsWith(`.${domain}`))) {
      const label = host.endsWith("sec.gov") ? "Official source" : "Marketplace source";
      return ` <a href="${escapeHtml(parsed.href)}" target="_blank" rel="noopener noreferrer">${label}</a>`;
    }
  } catch {
    return "";
  }
  return "";
}

function renderTrustReport(title, data) {
  const evidence = [...(data.supporting_evidence || []), ...(data.suspicious_patterns || [])];
  const evidenceMarkup = evidence.length
    ? `<ul class="trust-evidence">${evidence.map((item) => `<li><span class="evidence-type">${escapeHtml(item.type || "evidence")}</span>${escapeHtml(item.detail || "")}${trustedSourceLink(item.source)}</li>`).join("")}</ul>`
    : '<p class="mb-0">No warning patterns matched. Identity and safety are not verified by this alone.</p>';
  const recommendations = (data.recommendations || []).map((item) => `<li>${escapeHtml(item)}</li>`).join("");
  return `<section class="result-panel">
    <div class="result-top"><div><span class="eyebrow">TRUSTCHECK REPORT</span><h3 class="mt-2 mb-0">${escapeHtml(title)}</h3><span class="verification-label">${escapeHtml(data.verification_status || "Rule-based indicator")}</span></div><div class="score-ring risk-${escapeHtml(data.risk_level.toLowerCase())}"><strong>${Number(data.risk_score) || 0}</strong><small>/100</small></div></div>
    <div class="progress risk-progress mt-3" role="progressbar" aria-label="Risk score" aria-valuenow="${Number(data.risk_score) || 0}" aria-valuemin="0" aria-valuemax="100"><div class="progress-bar risk-fill-${escapeHtml(data.risk_level.toLowerCase())}" data-score="${Number(data.risk_score) || 0}"></div></div>
    <div class="trust-facts mt-4">${trustRows(title, data)}</div>
    <h4 class="mt-4">Evidence and indicators</h4>${evidenceMarkup}
    ${data.data_limits?.length ? `<p class="trust-limit"><strong>Data limits:</strong> ${data.data_limits.map(escapeHtml).join(" ")}</p>` : ""}
    ${recommendations ? `<h4 class="mt-4">Safety recommendations</h4><ul class="recommendations">${recommendations}</ul>` : ""}
  </section>`;
}

function bindTrustForm(formId, endpoint, resultId, title, bodyFactory) {
  document.getElementById(formId).addEventListener("submit", async function (event) {
    event.preventDefault();
    const resultHolder = document.getElementById(resultId);
    try {
      const result = await api(endpoint, {
        method: "POST",
        body: bodyFactory(new FormData(event.currentTarget))
      });
      resultHolder.innerHTML = renderTrustReport(title, result);
      resultHolder.hidden = false;
      const progress = resultHolder.querySelector("[data-score]");
      if (progress) {
        progress.style.width = `${Math.max(0, Math.min(100, Number(result.risk_score) || 0))}%`;
      }
      resultHolder.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch (error) {
      showNotice(error.message, "error");
    }
  });
}

async function loadAdmin() {
  try {
    const [result, articles, questions] = await Promise.all([
      api("/admin"),
      api("/admin/articles"),
      api("/admin/quiz")
    ]);
    adminArticles = articles.articles;
    adminQuestions = questions.questions;
    document.getElementById("admin-stats").innerHTML = [
      ["fa-users", result.stats.users, "Registered users"],
      ["fa-shield-halved", result.stats.total_checks, "Total verification checks"],
      ["fa-building-shield", result.stats.company_checks, "Company checks"],
      ["fa-users", result.stats.employee_checks, "Employee checks"],
      ["fa-globe", result.stats.website_checks, "Website checks"],
      ["fa-cart-shopping", result.stats.shopping_checks, "Shopping checks"],
      ["fa-flag", result.stats.reports, "Total scam reports"],
      ["fa-clock", result.stats.open_reports, "Reports awaiting resolution"],
      ["fa-message", result.stats.message_checks, "Message checks"],
      ["fa-link", result.stats.url_checks, "URL checks"],
      ["fa-triangle-exclamation", result.stats.high_risk, "High-risk indicators"]
    ].map(([icon, value, label]) => `<div class="col-6 col-xl-3"><div class="stat-card admin-stat-card"><span class="stat-icon"><i class="fa-solid ${icon}"></i></span><strong>${Number(value).toLocaleString()}</strong><span>${label}</span></div></div>`).join("");
    document.getElementById("admin-recent-activity").innerHTML = renderAdminActivity(result.recent_activity);
    document.getElementById("admin-reports").innerHTML = renderAdminReports(result.reports, result.statuses);
    document.getElementById("admin-users").innerHTML = renderAdminUsers(result.users);
    document.getElementById("admin-articles").innerHTML = renderAdminArticles(adminArticles);
    document.getElementById("admin-quiz-list").innerHTML = renderAdminQuiz(adminQuestions);
    drawAdminChart("admin-check-chart", "bar", result.check_totals);
    drawAdminChart("admin-category-chart", "doughnut", result.report_categories);
  } catch (error) {
    showNotice(error.message, "error");
  }
}

function drawAdminChart(canvasId, type, values) {
  const canvas = document.getElementById(canvasId);
  if (!window.Chart || !canvas) {
    return;
  }
  if (adminCharts[canvasId]) {
    adminCharts[canvasId].destroy();
  }
  const labels = Object.keys(values || {});
  const chartValues = labels.map((label) => Number(values[label]) || 0);
  adminCharts[canvasId] = new window.Chart(canvas, {
    type,
    data: {
      labels: labels.length ? labels.map((label) => label.replaceAll("_", " ")) : ["No data yet"],
      datasets: [{ data: labels.length ? chartValues : [0], backgroundColor: ["#16a34a", "#14532d", "#86efac", "#0ea5e9", "#f59e0b", "#7c3aed", "#ef4444"], borderColor: "#ffffff", borderWidth: 2 }]
    },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: type === "doughnut" ? "bottom" : "top" } }, scales: type === "bar" ? { y: { beginAtZero: true, ticks: { precision: 0 } } } : {} }
  });
}

function renderAdminArticles(articles) {
  if (!articles.length) {
    return '<div class="empty-state"><p>No awareness articles found.</p></div>';
  }
  return `<div class="admin-content-list">${articles.map((article) => `<article class="admin-content-item"><div><strong>${escapeHtml(article.title)}</strong><span>${escapeHtml(article.category)} · ${escapeHtml(article.summary)}</span></div><div class="admin-actions"><button class="btn btn-sm btn-outline-info" type="button" data-edit-article="${article.id}">Edit</button><button class="btn btn-sm btn-outline-danger" type="button" data-delete-article="${article.id}">Delete</button></div></article>`).join("")}</div>`;
}

function renderAdminQuiz(questions) {
  if (!questions.length) {
    return '<div class="empty-state"><p>No quiz questions found.</p></div>';
  }
  return `<div class="admin-content-list">${questions.map((question) => `<article class="admin-content-item"><div><strong>${escapeHtml(question.question)}</strong><span>${question.options.length} options · correct option ${question.answer}${question.is_active ? "" : " · inactive"}</span></div><div class="admin-actions"><button class="btn btn-sm btn-outline-info" type="button" data-edit-question="${question.id}">Edit</button><button class="btn btn-sm btn-outline-danger" type="button" data-delete-question="${question.id}">Delete</button></div></article>`).join("")}</div>`;
}

function resetArticleForm() {
  document.getElementById("article-form").reset();
  document.getElementById("article-id").value = "";
  document.getElementById("article-cancel").hidden = true;
}

function resetQuizForm() {
  document.getElementById("admin-quiz-form").reset();
  document.getElementById("quiz-question-id").value = "";
  document.getElementById("quiz-cancel").hidden = true;
}

function isAllowedImage(file) {
  return Boolean(file) && ["image/png", "image/jpeg", "image/webp"].includes(file.type) && file.size > 0 && file.size <= 4 * 1024 * 1024;
}

async function extractImageText(file, language) {
  if (!isAllowedImage(file)) {
    throw new Error("Choose a PNG, JPEG or WebP image no larger than 4 MB.");
  }
  if (!window.Tesseract) {
    throw new Error("The OCR library is unavailable. Check your internet connection and retry.");
  }
  let bitmap;
  try {
    bitmap = await createImageBitmap(file);
    if (bitmap.width * bitmap.height > 25000000) {
      throw new Error("Image dimensions must not exceed 25 megapixels.");
    }
  } finally {
    if (bitmap) {
      bitmap.close();
    }
  }
  const languages = { en: "eng", hi: "hin", te: "tel" };
  const result = await window.Tesseract.recognize(file, languages[language] || "eng");
  return (result.data.text || "").trim();
}

async function runOcr(fileInputId, statusId, buttonId, targetId, language) {
  const input = document.getElementById(fileInputId);
  const status = document.getElementById(statusId);
  const button = document.getElementById(buttonId);
  button.disabled = true;
  status.textContent = "Reading image locally…";
  try {
    const text = await extractImageText(input.files[0], language);
    if (!text) {
      throw new Error("No readable text was found in that image.");
    }
    const target = document.getElementById(targetId);
    target.value = target.value ? `${target.value}\n${text}` : text;
    target.hidden = false;
    status.textContent = "Text extracted in this browser. Review it before submitting.";
  } catch (error) {
    status.textContent = error.message;
    showNotice(error.message, "error");
  } finally {
    button.disabled = false;
  }
}

async function decodeQr(file) {
  if (!isAllowedImage(file)) {
    throw new Error("Choose a PNG, JPEG or WebP image no larger than 4 MB.");
  }
  if (!window.jsQR) {
    throw new Error("The QR decoding library is unavailable. Check your internet connection and retry.");
  }
  const objectUrl = URL.createObjectURL(file);
  try {
    const image = new Image();
    image.src = objectUrl;
    await image.decode();
    if (image.naturalWidth * image.naturalHeight > 25000000) {
      throw new Error("That image is too large to decode safely.");
    }
    const canvas = document.createElement("canvas");
    canvas.width = image.naturalWidth;
    canvas.height = image.naturalHeight;
    const context = canvas.getContext("2d", { willReadFrequently: true });
    context.drawImage(image, 0, 0);
    const result = window.jsQR(context.getImageData(0, 0, canvas.width, canvas.height).data, canvas.width, canvas.height);
    if (!result) {
      throw new Error("No QR code was found in this image.");
    }
    return result.data;
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

async function captureApplicationScreenshot(viewName, button) {
  const allowedViews = new Set(["home", "trustcheck"]);
  if (!allowedViews.has(viewName)) {
    showNotice("Choose a supported public application page to capture.", "error");
    return;
  }
  if (!window.html2canvas) {
    showNotice("The screenshot library is unavailable. Check your internet connection and retry.", "error");
    return;
  }
  const target = document.querySelector(`.view[data-view="${viewName}"]`);
  const previous = document.querySelector(".view:not([hidden])");
  if (!target || !previous) {
    showNotice("The requested application page is not available.", "error");
    return;
  }
  button.disabled = true;
  previous.hidden = true;
  target.hidden = false;
  try {
    if (viewName === "home") {
      await loadHomeStats();
    }
    const canvas = await window.html2canvas(target, {
      backgroundColor: "#F0FDF4",
      scale: 0.6,
      useCORS: false,
      logging: false
    });
    const image = document.querySelector(`[data-download-screenshot="${viewName}"]`).parentElement.querySelector(".captured-screenshot");
    const download = document.querySelector(`[data-download-screenshot="${viewName}"]`);
    image.src = canvas.toDataURL("image/png");
    image.hidden = false;
    download.href = image.src;
    download.hidden = false;
    const preview = image.closest(".preview-window");
    preview.querySelectorAll(".preview-bar, .preview-content").forEach((item) => { item.hidden = true; });
    showNotice("A screenshot was captured locally. Download it if you want to keep a copy; it was not uploaded.", "success");
  } catch (error) {
    showNotice(`Could not capture the page screenshot: ${error.message}`, "error");
  } finally {
    target.hidden = true;
    previous.hidden = false;
    button.disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", async function () {
  document.getElementById("main-search-form").addEventListener("submit", function (event) {
    event.preventDefault();
    const value = document.getElementById("main-search-input").value.trim();
    const kind = document.getElementById("quick-search-kind").value;
    if (kind === "company" && value.length > 160) {
      showNotice("Company names must be 160 characters or fewer.", "error");
      return;
    }
    if (kind === "url" && value.length > 2048) {
      showNotice("URLs must be 2,048 characters or fewer.", "error");
      return;
    }
    const page = kind === "company" ? "trustcheck" : kind;
    navigate(page);
    if (kind === "company") {
      document.getElementById("company-name").value = value;
      document.getElementById("company-form").requestSubmit();
    } else if (kind === "url") {
      document.getElementById("url-input").value = value;
      document.getElementById("url-form").requestSubmit();
    } else {
      document.getElementById("message-input").value = value;
      document.getElementById("message-form").requestSubmit();
    }
  });

  document.getElementById("message-form").addEventListener("submit", async function (event) {
    event.preventDefault();
    const output = document.getElementById("message-result");
    try {
      const result = await api("/message-check", {
        method: "POST",
        body: JSON.stringify({
          message: document.getElementById("message-input").value,
          channel: document.getElementById("message-channel").value,
          language: document.getElementById("message-language").value
        })
      });
      output.innerHTML = renderScore(result, "message");
      output.hidden = false;
      output.querySelector("[data-score]").style.width = `${result.score}%`;
      showNotice("Message review complete. Treat the result as an indicator, not a guarantee.", "success");
    } catch (error) {
      showNotice(error.message, "error");
    }
  });

  document.getElementById("url-form").addEventListener("submit", async function (event) {
    event.preventDefault();
    const output = document.getElementById("url-result");
    try {
      const result = await api("/url-check", {
        method: "POST",
        body: JSON.stringify({ url: document.getElementById("url-input").value })
      });
      output.innerHTML = renderScore(result, "url");
      output.hidden = false;
      output.querySelector("[data-score]").style.width = `${result.score}%`;
      showNotice("URL pattern review complete. This check did not visit the site.", "success");
    } catch (error) {
      showNotice(error.message, "error");
    }
  });

  document.getElementById("message-ocr-button").addEventListener("click", () => runOcr(
    "message-screenshot", "message-ocr-status", "message-ocr-button", "message-input",
    document.getElementById("message-language").value
  ));
  document.getElementById("social-ocr-button").addEventListener("click", () => runOcr(
    "social-screenshot", "social-ocr-status", "social-ocr-button", "social-ad-text",
    document.getElementById("social-language").value
  ));
  document.getElementById("report-ocr-button").addEventListener("click", () => runOcr(
    "report-image", "report-ocr-status", "report-ocr-button", "report-ocr-text",
    document.getElementById("report-language").value
  ));
  document.getElementById("qr-form").addEventListener("submit", async function (event) {
    event.preventDefault();
    const status = document.getElementById("qr-status");
    const decodedWrap = document.getElementById("qr-decoded-wrap");
    const checkButton = document.getElementById("qr-check-button");
    status.textContent = "Decoding locally…";
    checkButton.hidden = true;
    decodedWrap.hidden = true;
    try {
      const value = await decodeQr(document.getElementById("qr-image").files[0]);
      document.getElementById("qr-decoded").value = value;
      decodedWrap.hidden = false;
      const candidate = value.trim();
      const resemblesUrl = /^(?:https?:\/\/|www\.)/i.test(candidate);
      checkButton.hidden = !resemblesUrl;
      status.textContent = resemblesUrl ? "QR decoded. Review the destination, then choose Check URL; it will not be opened." : "QR decoded as text. It was not opened.";
    } catch (error) {
      status.textContent = error.message;
      showNotice(error.message, "error");
    }
  });
  document.getElementById("qr-check-button").addEventListener("click", function () {
    const value = document.getElementById("qr-decoded").value.trim();
    document.getElementById("url-input").value = value.startsWith("www.") ? `https://${value}` : value;
    navigate("url");
    document.getElementById("url-form").requestSubmit();
  });

  bindTrustForm("company-form", "/trustcheck/company", "company-result", "Company verification", (form) => JSON.stringify({
    company_name: form.get("company_name"),
    website: form.get("website")
  }));
  bindTrustForm("offer-form", "/trustcheck/offer", "offer-result", "Shopping offer", (form) => JSON.stringify({
    url: form.get("url"),
    payment_text: form.get("payment_text"),
    product_name: form.get("product_name"),
    original_price: form.get("original_price"),
    offer_price: form.get("offer_price"),
    marketplace_name: form.get("marketplace_name")
  }));
  bindTrustForm("discount-form", "/trustcheck/discount", "discount-result", "Discount check", (form) => JSON.stringify({
    product_name: form.get("product_name"),
    original_price: form.get("original_price"),
    discounted_price: form.get("discounted_price")
  }));
  bindTrustForm("trust-website-form", "/trustcheck/website", "trust-website-result", "Website check", (form) => JSON.stringify({
    url: form.get("url")
  }));
  bindTrustForm("seller-form", "/trustcheck/seller", "seller-result", "Seller check", (form) => JSON.stringify({
    seller_name: form.get("seller_name"),
    marketplace_url: form.get("marketplace_url")
  }));
  bindTrustForm("social-ad-form", "/trustcheck/social-ad", "social-ad-result", "Social advertisement", (form) => {
    const sanitized = new FormData();
    ["platform", "ad_text", "url"].forEach((key) => sanitized.append(key, form.get(key) || ""));
    return sanitized;
  });
  bindTrustForm("job-offer-form", "/trustcheck/job-offer", "job-offer-result", "Job and internship offer", (form) => JSON.stringify({
    company_name: form.get("company_name"),
    url: form.get("url"),
    offer_text: form.get("offer_text"),
    language: form.get("language")
  }));

  document.getElementById("register-form").addEventListener("submit", async function (event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    try {
      const result = await api("/auth/register", {
        method: "POST",
        body: JSON.stringify({ name: form.get("name"), email: form.get("email"), password: form.get("password") })
      });
      currentUser = result.user;
      updateNavigation();
      showNotice("Your account is ready. Welcome to ScamShield.", "success");
      navigate("dashboard");
    } catch (error) {
      showNotice(error.message, "error");
    }
  });

  document.getElementById("login-form").addEventListener("submit", async function (event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    try {
      const result = await api("/auth/login", {
        method: "POST",
        body: JSON.stringify({ email: form.get("email"), password: form.get("password") })
      });
      currentUser = result.user;
      updateNavigation();
      showNotice("You are signed in.", "success");
      navigate(currentUser.role === "admin" ? "admin" : "dashboard");
    } catch (error) {
      showNotice(error.message, "error");
    }
  });

  document.querySelectorAll(".logout-button").forEach((button) => button.addEventListener("click", async function () {
    try {
      await api("/auth/logout", { method: "POST", body: JSON.stringify({}) });
      currentUser = null;
      updateNavigation();
      showNotice("You have been signed out.", "info");
      navigate("home");
    } catch (error) {
      showNotice(error.message, "error");
    }
  }));

  document.querySelectorAll(".dashboard-sidebar [data-scroll-target]").forEach((link) => {
    link.addEventListener("click", function (event) {
      const targetId = link.dataset.scrollTarget;
      if (!document.getElementById(targetId)) {
        return;
      }
      event.preventDefault();
      navigate(link.getAttribute("href").slice(1));
      window.setTimeout(() => {
        document.getElementById(targetId).scrollIntoView({ behavior: "smooth", block: "start" });
      }, 80);
    });
  });

  document.getElementById("report-form").addEventListener("submit", async function (event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const descriptionParts = [String(form.get("description") || "").trim()];
    const reportUrl = document.getElementById("report-url").value.trim();
    const ocrText = document.getElementById("report-ocr-text").value.trim();
    if (ocrText) {
      descriptionParts.push(`Reviewed screenshot text: ${ocrText}`);
    }
    const description = descriptionParts.join("\n\n");
    const urlAnnotation = reportUrl ? `\n\nSuspicious URL supplied by reporter: ${reportUrl}` : "";
    if ((description + urlAnnotation).length > 5000) {
      showNotice("The report description, URL and reviewed OCR text must total 5,000 characters or fewer.", "error");
      return;
    }
    try {
      await api("/reports", {
        method: "POST",
        body: JSON.stringify({ category: form.get("category"), description, contact: form.get("contact"), suspicious_url: reportUrl })
      });
      event.currentTarget.reset();
      showNotice("Your report has been submitted for review.", "success");
      navigate("dashboard");
    } catch (error) {
      showNotice(error.message, "error");
    }
  });

  document.getElementById("quiz-form").addEventListener("submit", async function (event) {
    event.preventDefault();
    const answers = quizQuestions.map((_, index) => {
      const selected = document.querySelector(`input[name="q${index}"]:checked`);
      return selected ? Number(selected.value) : -1;
    });
    try {
      const result = await api("/quiz", { method: "POST", body: JSON.stringify({ answers }) });
      const panel = document.getElementById("quiz-result");
      panel.innerHTML = `<div class="quiz-score"><span class="eyebrow">YOUR RESULT</span><h2>${result.score} <small>/ ${result.total} correct</small></h2><p>${result.score === result.total ? "Excellent awareness — keep verifying independently." : "Review the explanations below to strengthen your habits."}</p>${result.answers.map((answer) => `<div class="quiz-explanation ${answer.correct ? "correct-answer" : "wrong-answer"}"><i class="fa-solid ${answer.correct ? "fa-circle-check" : "fa-circle-info"} me-2"></i>${escapeHtml(answer.explanation)}</div>`).join("")}</div>`;
      panel.hidden = false;
      if (currentUser) {
        loadDashboard();
      }
    } catch (error) {
      showNotice(error.message, "error");
    }
  });

  document.getElementById("admin-reports").addEventListener("click", async function (event) {
    const saveButton = event.target.closest("[data-save-report]");
    const deleteButton = event.target.closest("[data-delete-report]");
    try {
      if (saveButton) {
        const id = saveButton.dataset.saveReport;
        const status = document.querySelector(`[data-report-status="${id}"]`).value;
        await api(`/admin/reports/${id}`, { method: "PATCH", body: JSON.stringify({ status }) });
        showNotice("Report status updated.", "success");
        await loadAdmin();
      } else if (deleteButton && window.confirm("Delete this report permanently?")) {
        await api(`/admin/reports/${deleteButton.dataset.deleteReport}`, { method: "DELETE" });
        showNotice("Report deleted.", "success");
        await loadAdmin();
      }
    } catch (error) {
      showNotice(error.message, "error");
    }
  });

  document.getElementById("admin-users").addEventListener("click", async function (event) {
    const button = event.target.closest("[data-toggle-user]");
    if (!button) {
      return;
    }
    try {
      await api(`/admin/users/${button.dataset.toggleUser}`, {
        method: "PATCH",
        body: JSON.stringify({ is_active: button.dataset.active !== "true" })
      });

      document.getElementById("article-form").addEventListener("submit", async function (event) {
        event.preventDefault();
        const id = document.getElementById("article-id").value;
        const body = JSON.stringify({
          title: document.getElementById("article-title").value,
          category: document.getElementById("article-category").value,
          summary: document.getElementById("article-summary").value,
          body: document.getElementById("article-body").value
        });
        try {
          await api(id ? `/admin/articles/${id}` : "/admin/articles", { method: id ? "PATCH" : "POST", body });
          resetArticleForm();
          showNotice("Awareness article saved.", "success");
          await loadAdmin();
        } catch (error) {
          showNotice(error.message, "error");
        }
      });
      document.getElementById("article-cancel").addEventListener("click", resetArticleForm);
      document.getElementById("admin-articles").addEventListener("click", async function (event) {
        const edit = event.target.closest("[data-edit-article]");
        const remove = event.target.closest("[data-delete-article]");
        if (edit) {
          const article = adminArticles.find((item) => item.id === Number(edit.dataset.editArticle));
          if (!article) {
            showNotice("That article is no longer available. Refresh the admin page.", "error");
            return;
          }
          document.getElementById("article-id").value = article.id;
          document.getElementById("article-title").value = article.title;
          document.getElementById("article-category").value = article.category;
          document.getElementById("article-summary").value = article.summary;
          document.getElementById("article-body").value = article.body;
          document.getElementById("article-cancel").hidden = false;
          document.getElementById("article-form").scrollIntoView({ behavior: "smooth", block: "center" });
          return;
        }
        if (remove && window.confirm("Delete this awareness article?")) {
          try {
            await api(`/admin/articles/${remove.dataset.deleteArticle}`, { method: "DELETE" });
            showNotice("Awareness article deleted.", "success");
            await loadAdmin();
          } catch (error) {
            showNotice(error.message, "error");
          }
        }
      });

      document.getElementById("admin-quiz-form").addEventListener("submit", async function (event) {
        event.preventDefault();
        const options = document.getElementById("quiz-options").value.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
        const answer = Number(document.getElementById("quiz-answer").value);
        if (!Number.isInteger(answer) || answer < 0 || answer >= options.length) {
          showNotice("The correct option number must match an option, starting with 0.", "error");
          return;
        }
        const id = document.getElementById("quiz-question-id").value;
        const currentQuestion = adminQuestions.find((item) => item.id === Number(id));
        const payload = {
          question: document.getElementById("quiz-question").value,
          options,
          answer,
          explanation: document.getElementById("quiz-explanation").value
        };
        if (id) {
          payload.is_active = currentQuestion ? currentQuestion.is_active : true;
        }
        try {
          await api(id ? `/admin/quiz/${id}` : "/admin/quiz", { method: id ? "PATCH" : "POST", body: JSON.stringify(payload) });
          resetQuizForm();
          showNotice("Quiz question saved.", "success");
          await loadAdmin();
          const quizHolder = document.getElementById("quiz-questions");
          quizHolder.dataset.loaded = "";
          quizQuestions = [];
        } catch (error) {
          showNotice(error.message, "error");
        }
      });
      document.getElementById("quiz-cancel").addEventListener("click", resetQuizForm);
      document.getElementById("admin-quiz-list").addEventListener("click", async function (event) {
        const edit = event.target.closest("[data-edit-question]");
        const remove = event.target.closest("[data-delete-question]");
        if (edit) {
          const question = adminQuestions.find((item) => item.id === Number(edit.dataset.editQuestion));
          if (!question) {
            showNotice("That question is no longer available. Refresh the admin page.", "error");
            return;
          }
          document.getElementById("quiz-question-id").value = question.id;
          document.getElementById("quiz-question").value = question.question;
          document.getElementById("quiz-options").value = question.options.join("\n");
          document.getElementById("quiz-answer").value = question.answer;
          document.getElementById("quiz-explanation").value = question.explanation;
          document.getElementById("quiz-cancel").hidden = false;
          document.getElementById("admin-quiz-form").scrollIntoView({ behavior: "smooth", block: "center" });
          return;
        }
        if (remove && window.confirm("Delete this quiz question?")) {
          try {
            await api(`/admin/quiz/${remove.dataset.deleteQuestion}`, { method: "DELETE" });
            showNotice("Quiz question deleted.", "success");
            await loadAdmin();
            const quizHolder = document.getElementById("quiz-questions");
            quizHolder.dataset.loaded = "";
            quizQuestions = [];
          } catch (error) {
            showNotice(error.message, "error");
          }
        }
      });

      document.querySelectorAll("[data-capture-view]").forEach((button) => {
        button.addEventListener("click", () => captureApplicationScreenshot(button.dataset.captureView, button));
      });
      showNotice("User access updated.", "success");
      await loadAdmin();
    } catch (error) {
      showNotice(error.message, "error");
    }
  });

  window.addEventListener("hashchange", function () {
    renderPage(viewFromLocation());
  });

  try {
    await loadCsrfToken();
    await refreshUser();
  } catch (error) {
    updateNavigation();
    showNotice(error.message, "error");
  }
  renderPage(viewFromLocation());
});
