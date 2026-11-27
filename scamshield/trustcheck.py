import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from decimal import Decimal, InvalidOperation
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, unquote, urlsplit
from urllib.request import Request, urlopen

from .detection import analyze_message, analyze_url, contains_sensitive_secret

SEC_TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
SEC_FACTS_URL = "https://data.sec.gov/api/xbrl/companyfacts/CIK{cik}.json"
SEC_TICKERS_SOURCE = "https://www.sec.gov/edgar/sec-api-documentation"
UPLOAD_LIMIT = 4 * 1024 * 1024
_SEC_CACHE_TTL = 6 * 60 * 60
_SEC_CACHE = {}
_SEC_CACHE_LOCK = threading.Lock()
_AMAZON_TOKEN_CACHE = {}
_AMAZON_TOKEN_LOCK = threading.Lock()
_AMAZON_ITEM_CACHE = {}
_AMAZON_ITEM_LOCK = threading.Lock()
_AMAZON_ITEM_CACHE_TTL = 60
_SITE_STATUS_CACHE = {}
_SITE_STATUS_LOCK = threading.Lock()
_SITE_STATUS_CACHE_TTL = 60
AMAZON_CREATORS_API_SOURCE = "https://affiliate-program.amazon.in/creatorsapi/docs/en-us/introduction"
AMAZON_CREATORS_API_ENDPOINT = "https://creatorsapi.amazon/catalog/v1/getItems"

SHOPPING_DOMAINS = {
    "Amazon": {
        "amazon.com", "amazon.in", "amazon.co.uk", "amazon.ca", "amazon.de",
        "amazon.fr", "amazon.it", "amazon.es", "amazon.co.jp", "amazon.com.au",
        "amazon.com.br", "amazon.com.mx", "amazon.sg", "amazon.ae", "amazon.sa",
        "amazon.nl", "amazon.se", "amazon.pl", "amazon.eg",
    },
    "Flipkart": {"flipkart.com"},
    "Myntra": {"myntra.com"},
    "Meesho": {"meesho.com"},
}
REDIRECT_PARAMETERS = {"continue", "dest", "destination", "next", "redirect", "return", "target", "to", "url"}
PAYMENT_SCAM_PATTERNS = [
    (r"\b(?:pay|transfer|send)\b.{0,35}\b(?:gift cards?|crypto|bitcoin|upi|personal account)\b", 25, "Requests a payment method often abused in scams."),
    (r"\b(?:pay|transfer|send)\b.{0,35}\b(?:before delivery|outside (?:the )?platform|to (?:my|a) personal)\b", 30, "Pressures you to pay outside the marketplace's protected checkout."),
    (r"\b(?:upi pin|one[- ]time code|otp|password|banking pin)\b", 40, "Asks for a secret credential or one-time code that should never be shared."),
    (r"\b(?:advance fee|processing fee|release fee|customs fee)\b", 20, "Mentions an unexpected advance or release fee."),
]
AD_WARNING_PATTERNS = [
    (r"\b(?:limited time|act now|today only|last chance|urgent)\b", 10, "Uses urgency to push a quick decision."),
    (r"\b(?:giveaway|free (?:gift|iphone|phone|laptop)|winner|claim your prize)\b", 15, "Promotes a prize or free product that may be used to collect data or fees."),
    (r"\b(?:official account|brand ambassador|exclusive offer|verified partner)\b", 10, "Claims a brand affiliation that should be verified through the brand's official channels."),
]
KNOWN_BRANDS = {
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk"},
    "apple": {"apple.com"},
    "flipkart": {"flipkart.com"},
    "google": {"google.com"},
    "microsoft": {"microsoft.com"},
    "netflix": {"netflix.com"},
    "paypal": {"paypal.com"},
}


def _level(score):
    if score >= 65:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def _risk_result(score, evidence, recommendations, **details):
    bounded_score = max(0, min(100, int(score)))
    return {
        "risk_score": bounded_score,
        "risk_level": _level(bounded_score),
        "verification_status": "Needs review" if bounded_score >= 30 else "Unable to verify",
        "suspicious_patterns": evidence,
        "supporting_evidence": [],
        "recommendations": recommendations,
        **details,
    }


def _checked_url(value):
    result = analyze_url(value)
    parsed = urlsplit(result["url"])
    host = parsed.hostname.rstrip(".").lower() if parsed.hostname else ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        host = host.encode("idna").decode("ascii")
    return result, parsed, host


def _redirect_evidence(parsed, current_host):
    evidence = []
    for key, value in parse_qsl(parsed.query, keep_blank_values=False):
        if key.lower() not in REDIRECT_PARAMETERS:
            continue
        decoded = unquote(value).strip()
        if not decoded.startswith(("http://", "https://", "//")):
            continue
        nested = urlsplit(decoded if "://" in decoded else "https:" + decoded)
        nested_host = nested.hostname
        if nested_host and nested_host.rstrip(".").lower() != current_host:
            evidence.append({
                "type": "warning",
                "detail": f"Redirect parameter '{key}' points to a different hostname. It was not followed.",
            })
    return evidence


def _marketplace_for(host):
    for name, domains in SHOPPING_DOMAINS.items():
        if any(host == domain or host.endswith("." + domain) for domain in domains):
            return name
    return None


def _marketplace_domain_for(host, marketplace):
    domains = SHOPPING_DOMAINS.get(marketplace, set())
    return next(
        (domain for domain in sorted(domains, key=len, reverse=True) if host == domain or host.endswith("." + domain)),
        None,
    )


def _amazon_region_endpoint(domain):
    if domain in {"amazon.com", "amazon.ca", "amazon.com.mx", "amazon.com.br"}:
        return "https://api.amazon.com/auth/o2/token"
    if domain in {
        "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.it", "amazon.es", "amazon.nl",
        "amazon.se", "amazon.pl", "amazon.eg", "amazon.in", "amazon.ae", "amazon.sa",
    }:
        return "https://api.amazon.co.uk/auth/o2/token"
    if domain in {"amazon.co.jp", "amazon.sg", "amazon.com.au"}:
        return "https://api.amazon.co.jp/auth/o2/token"
    return None


def _amazon_api_configured(config):
    return all(
        isinstance(config.get(key), str) and config[key].strip()
        for key in ("client_id", "client_secret", "partner_tag")
    )


def _amazon_access_token(config, token_endpoint):
    now = time.monotonic()
    cache_key = (token_endpoint, config["client_id"])
    with _AMAZON_TOKEN_LOCK:
        cached = _AMAZON_TOKEN_CACHE.get(cache_key)
        if cached and cached[1] > now:
            return cached[0], None

    request = Request(
        token_endpoint,
        data=json.dumps({
            "grant_type": "client_credentials",
            "client_id": config["client_id"],
            "client_secret": config["client_secret"],
            "scope": "creatorsapi::default",
        }).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=6) as response:
            raw = response.read(64 * 1024 + 1)
        if len(raw) > 64 * 1024:
            return None, "Amazon token response exceeded the size limit."
        data = json.loads(raw.decode("utf-8"))
    except HTTPError as error:
        return None, f"Amazon token service returned HTTP {error.code}."
    except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError, OSError):
        return None, "Amazon token service could not be reached or returned invalid JSON."

    if not isinstance(data, dict):
        return None, "Amazon token service returned an unexpected response."
    token = data.get("access_token")
    if not isinstance(token, str) or not token:
        return None, "Amazon token service did not return an access token."
    try:
        lifetime = int(data.get("expires_in", 3600))
    except (TypeError, ValueError):
        lifetime = 3600
    with _AMAZON_TOKEN_LOCK:
        _AMAZON_TOKEN_CACHE[cache_key] = (token, now + max(1, lifetime - 60))
    return token, None


def _amazon_item_request(asin, marketplace_domain, config):
    token_endpoint = _amazon_region_endpoint(marketplace_domain)
    if not token_endpoint:
        return None, "Not connected (Amazon Creators API does not list this marketplace region).", None
    cache_key = (config["client_id"], config["partner_tag"], marketplace_domain, asin)
    now = time.monotonic()
    with _AMAZON_ITEM_LOCK:
        cached = _AMAZON_ITEM_CACHE.get(cache_key)
        if cached and cached[0] > now:
            return cached[1], None, cached[2]

    token, error = _amazon_access_token(config, token_endpoint)
    if error:
        return None, error, None

    marketplace = "www." + marketplace_domain
    payload = {
        "itemIds": [asin],
        "itemIdType": "ASIN",
        "marketplace": marketplace,
        "partnerTag": config["partner_tag"].strip(),
        "resources": [
            "itemInfo.title",
            "offersV2.listings.availability",
            "offersV2.listings.dealDetails",
            "offersV2.listings.isBuyBoxWinner",
            "offersV2.listings.merchantInfo",
            "offersV2.listings.price",
        ],
    }
    request = Request(
        AMAZON_CREATORS_API_ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-marketplace": marketplace,
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=8) as response:
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            return None, "Amazon Creators API response exceeded the size limit.", None
        data = json.loads(raw.decode("utf-8"))
    except HTTPError as error:
        return None, f"Amazon Creators API returned HTTP {error.code}.", None
    except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError, OSError):
        return None, "Amazon Creators API could not be reached or returned invalid JSON.", None

    if not isinstance(data, dict):
        return None, "Amazon Creators API returned an unexpected response.", None
    items_result = data.get("itemsResult")
    items = items_result.get("items", []) if isinstance(items_result, dict) else []
    if not isinstance(items, list) or not items:
        return None, "Amazon Creators API returned no product record for this ASIN.", None
    if not isinstance(items[0], dict):
        return None, "Amazon Creators API returned an invalid product record.", None
    if str(items[0].get("asin", "")).upper() != asin:
        return None, "Amazon Creators API response did not match the requested ASIN.", None
    checked_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with _AMAZON_ITEM_LOCK:
        _AMAZON_ITEM_CACHE[cache_key] = (now + _AMAZON_ITEM_CACHE_TTL, items[0], checked_at)
        expired_keys = [key for key, value in _AMAZON_ITEM_CACHE.items() if value[0] <= now]
        for key in expired_keys:
            del _AMAZON_ITEM_CACHE[key]
        if len(_AMAZON_ITEM_CACHE) > 256:
            oldest_key = min(_AMAZON_ITEM_CACHE, key=lambda key: _AMAZON_ITEM_CACHE[key][0])
            del _AMAZON_ITEM_CACHE[oldest_key]
    return items[0], None, checked_at


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, address, **kwargs):
        self._pinned_address = address
        super().__init__(host, **kwargs)

    def connect(self):
        sock = socket.create_connection(
            (self._pinned_address, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _probe_marketplace_site(host):
    if not any(host == "www." + domain for domains in SHOPPING_DOMAINS.values() for domain in domains):
        return "Not checked (host is not an allowlisted marketplace homepage)."
    try:
        addresses = {
            ipaddress.ip_address(info[4][0].split("%", 1)[0])
            for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        }
    except (OSError, ValueError):
        return "Unable to verify (official host DNS lookup failed)."
    if not addresses or any(not address.is_global for address in addresses):
        return "Unable to verify (non-public DNS result was blocked)."

    connection = _PinnedHTTPSConnection(
        host,
        str(sorted(addresses, key=lambda address: address.version)[0]),
        timeout=4,
        context=ssl.create_default_context(),
    )
    try:
        connection.request("HEAD", "/", headers={"Host": host, "User-Agent": "ScamShield/1.0"})
        response = connection.getresponse()
        if 300 <= response.status < 400:
            return f"Redirect response (HTTP {response.status}); not followed."
        if 200 <= response.status < 300:
            return f"Reachable (HTTP {response.status}); product page not checked."
        return f"Responding (HTTP {response.status}); availability is inconclusive."
    except (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException):
        return "Unable to verify (official host did not return a usable HTTPS response)."
    finally:
        connection.close()


def _marketplace_site_status(domain):
    if not domain:
        return "Not checked (marketplace domain not recognized)", None
    host = "www." + domain
    now = time.monotonic()
    with _SITE_STATUS_LOCK:
        cached = _SITE_STATUS_CACHE.get(host)
        if cached and cached[1] > now:
            return cached[0], f"https://{host}/"
    status = _probe_marketplace_site(host)
    with _SITE_STATUS_LOCK:
        _SITE_STATUS_CACHE[host] = (status, now + _SITE_STATUS_CACHE_TTL)
    return status, f"https://{host}/"


def _asin_from_product_url(parsed):
    match = re.search(
        r"/(?:dp|product|gp/product|gp/aw/d)/([A-Za-z0-9]{10})(?:/|$)",
        unquote(parsed.path),
        flags=re.IGNORECASE,
    )
    return match.group(1).upper() if match else None


def _marketplace_product_result(marketplace, domain, parsed, amazon_config):
    result = {
        "marketplace_api_status": "Not connected (no authorized marketplace API configured).",
        "product_listing_status": "Not connected",
        "listing_title": "Unable to verify",
        "api_current_price": "Unable to verify",
        "api_reference_price": "Unable to verify",
        "api_discount_percentage": "Unable to verify",
        "api_price_source": "Unable to verify",
        "api_availability": "Unable to verify",
        "api_deal_details": "Unable to verify",
        "seller": "Unable to verify",
        "seller_identity": "Unable to verify",
        "rating": "Unable to verify",
        "review_count": "Unable to verify",
        "seller_rating_status": "Not connected",
        "historical_price": "Not connected (no authorized historical-price source configured).",
        "cross_marketplace_price_comparison": "Not connected (no authorized APIs configured for other marketplaces).",
        "official_offer_status": "Unable to verify",
        "coupon_verification": "Not connected (no official coupon source configured).",
        "marketplace_api_source": None,
        "product_source_url": None,
        "api_checked_at": None,
        "supporting_evidence": [],
    }
    if marketplace != "Amazon":
        if marketplace == "Flipkart":
            result["marketplace_api_source"] = "https://affiliate.flipkart.com/tools/affiliate-tools-info"
        return result
    result["marketplace_api_source"] = AMAZON_CREATORS_API_SOURCE
    result["supporting_evidence"].append({
        "type": "official_source",
        "detail": "Amazon Creators API documentation. Product data is only queried when valid server-side API credentials are configured.",
        "source": AMAZON_CREATORS_API_SOURCE,
    })
    if not _amazon_api_configured(amazon_config):
        result["marketplace_api_status"] = "Not connected (Amazon Creators API credentials are not configured)."
        result["product_listing_status"] = "Not connected (Amazon Creators API credentials are not configured)."
        return result

    asin = _asin_from_product_url(parsed)
    if not asin:
        result["marketplace_api_status"] = "Unable to verify (Amazon product URL did not contain a supported ASIN)."
        result["product_listing_status"] = "Unable to verify (no supported ASIN found in the submitted URL)."
        result["marketplace_api_source"] = AMAZON_CREATORS_API_SOURCE
        return result

    item, error, checked_at = _amazon_item_request(asin, domain, amazon_config)
    result["marketplace_api_source"] = AMAZON_CREATORS_API_SOURCE
    if error:
        result["marketplace_api_status"] = error
        result["product_listing_status"] = error
        return result

    item_info = item.get("itemInfo")
    title_info = item_info.get("title") if isinstance(item_info, dict) else None
    title = title_info.get("displayValue") if isinstance(title_info, dict) else None
    offers = item.get("offersV2")
    listings = offers.get("listings", []) if isinstance(offers, dict) else []
    listings = listings if isinstance(listings, list) else []
    listings = [offer for offer in listings if isinstance(offer, dict)]
    listing = next((offer for offer in listings if offer.get("isBuyBoxWinner")), None)
    if listing is None and listings:
        listing = listings[0]
    result["marketplace_api_status"] = "Amazon Creators API returned product data."
    result["product_listing_status"] = "Product record returned by Amazon Creators API."
    result["listing_title"] = title if isinstance(title, str) and title else "Not returned by API"
    result["api_checked_at"] = checked_at
    result["product_source_url"] = f"https://www.{domain}/dp/{asin}"
    result["seller_rating_status"] = "Seller ratings and review counts are not provided by this API response."
    if listing:
        price = listing.get("price")
        price = price if isinstance(price, dict) else {}
        money = price.get("money")
        money = money if isinstance(money, dict) else {}
        amount = money.get("amount")
        currency = money.get("currency")
        display_amount = money.get("displayAmount")
        if isinstance(amount, (int, float)) and currency:
            result["api_current_price"] = display_amount or f"{currency} {amount}"
            result["api_price_source"] = "Amazon Creators API current offer response."
        saving_basis_data = price.get("savingBasis")
        saving_basis_data = saving_basis_data if isinstance(saving_basis_data, dict) else {}
        saving_basis = saving_basis_data.get("money")
        saving_basis = saving_basis if isinstance(saving_basis, dict) else {}
        basis_amount = saving_basis.get("amount")
        basis_currency = saving_basis.get("currency")
        if isinstance(basis_amount, (int, float)) and basis_currency:
            result["api_reference_price"] = saving_basis.get("displayAmount") or f"{basis_currency} {basis_amount}"
        savings_data = price.get("savings")
        savings_data = savings_data if isinstance(savings_data, dict) else {}
        savings_percentage = savings_data.get("percentage")
        if isinstance(savings_percentage, (int, float)):
            result["api_discount_percentage"] = savings_percentage
        availability = listing.get("availability")
        availability = availability if isinstance(availability, dict) else {}
        result["api_availability"] = availability.get("message") or availability.get("type") or "Not returned by API"
        merchant_info = listing.get("merchantInfo")
        merchant_name = merchant_info.get("name") if isinstance(merchant_info, dict) else None
        if isinstance(merchant_name, str) and merchant_name.strip():
            result["seller"] = merchant_name.strip()
            result["seller_identity"] = "Marketplace-reported seller display name; legal identity not independently verified."
        deal_details = listing.get("dealDetails")
        if isinstance(deal_details, dict) and deal_details:
            detail_parts = [
                deal_details.get("badge"),
                deal_details.get("accessType"),
                deal_details.get("endTime"),
            ]
            result["api_deal_details"] = "; ".join(
                value for value in detail_parts if isinstance(value, str) and value
            ) or "Deal details returned; no display fields were provided."
            result["official_offer_status"] = "Deal details returned by Amazon Creators API at query time."
        else:
            result["api_deal_details"] = "No deal details returned by API."
            result["official_offer_status"] = "No deal details returned by API; this does not prove no promotion exists."

    result["supporting_evidence"].extend([
        {
            "type": "marketplace_listing",
            "detail": (
                f"Amazon Creators API returned ASIN {asin} at {result['api_checked_at']}. "
                f"Current offer: {result['api_current_price']}; seller display: {result['seller']}; "
                f"availability: {result['api_availability']}."
            ),
            "source": result["product_source_url"],
        },
    ])
    return result


def _payment_indicators(text):
    evidence = []
    score = 0
    for pattern, points, explanation in PAYMENT_SCAM_PATTERNS:
        if re.search(pattern, text, flags=re.IGNORECASE):
            score += points
            evidence.append({"type": "warning", "detail": explanation})
    return score, evidence


def _contains_secret_value(text):
    return contains_sensitive_secret(text)


def website_authenticity(url):
    url_result, parsed, host = _checked_url(url)
    evidence = [
        {"type": "indicator", "detail": detail}
        for detail in url_result["suspicious_patterns"]
    ]
    evidence.extend(_redirect_evidence(parsed, host))

    for brand, official_domains in KNOWN_BRANDS.items():
        if brand in host and not any(host == domain or host.endswith("." + domain) for domain in official_domains):
            evidence.append({
                "type": "warning",
                "detail": f"The hostname contains '{brand}', but does not match the listed official domain.",
            })
            break
    score = url_result["score"]
    score += sum(20 if item["type"] == "warning" else 0 for item in evidence)
    evidence = list({item["detail"]: item for item in evidence}.values())
    return _risk_result(
        score,
        evidence,
        [
            "This check parses the address only; it does not open the website or follow redirects.",
            "For sign-in or payments, navigate through the company's official app or a saved bookmark.",
            "HTTPS encrypts a connection but does not prove a site is legitimate.",
        ],
        submitted_url=url_result["url"],
        hostname=host,
        https=url_result["https"],
        website_status="Warning indicators found" if score >= 30 else "Unable to verify ownership",
    )


def _normalize_company_name(value):
    return " ".join(re.findall(r"[a-z0-9]+", value.casefold()))


def _fetch_sec_json(url, user_agent, max_bytes):
    now = time.monotonic()
    with _SEC_CACHE_LOCK:
        cached = _SEC_CACHE.get(url)
        if cached and now - cached[0] < _SEC_CACHE_TTL:
            return cached[1], None
    request = Request(url, headers={"User-Agent": user_agent, "Accept": "application/json"})
    try:
        with urlopen(request, timeout=6) as response:
            raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None, "The official SEC response exceeded the configured size limit."
        data = json.loads(raw.decode("utf-8"))
    except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as error:
        return None, f"The official SEC source could not be reached: {type(error).__name__}."
    with _SEC_CACHE_LOCK:
        _SEC_CACHE[url] = (now, data)
    return data, None


def _employee_facts(company_facts):
    fact = (
        company_facts.get("facts", {})
        .get("dei", {})
        .get("EntityNumberOfEmployees", {})
    )
    observations = []
    for unit, values in fact.get("units", {}).items():
        for value in values:
            if value.get("form") not in {"10-K", "20-F", "40-F"}:
                continue
            if not isinstance(value.get("val"), (int, float)) or not value.get("filed"):
                continue
            observations.append({
                "count": int(value["val"]),
                "filed": value["filed"],
                "period_end": value.get("end"),
                "form": value.get("form"),
                "unit": unit,
                "accession": value.get("accn"),
            })
    return observations


def _growth_history(observations):
    by_period = {}
    for observation in observations:
        period = observation.get("period_end") or observation["filed"]
        previous = by_period.get(period)
        if previous is None or observation["filed"] > previous["filed"]:
            by_period[period] = observation
    history = sorted(by_period.values(), key=lambda item: (item.get("period_end") or item["filed"], item["filed"]))[-5:]
    return [
        {
            "employee_count": item["count"],
            "reporting_date": item.get("period_end") or item["filed"],
            "filing_date": item["filed"],
            "filing_type": item["form"],
        }
        for item in history
    ]


def verify_company(company_name, website=None, sec_user_agent=""):
    name = company_name.strip() if isinstance(company_name, str) else ""
    if not 2 <= len(name) <= 160:
        raise ValueError("Enter a company name between 2 and 160 characters.")

    evidence = []
    company_record = None
    employees = {
        "reported_count": None,
        "reporting_date": None,
        "source": "Not publicly available from configured sources",
        "source_url": None,
        "scope_note": "No official employee-count fact was retrieved.",
    }
    growth = []
    lookup_status = "Unable to verify"
    cik = None
    ticker = None

    if sec_user_agent and "@" in sec_user_agent:
        tickers, error = _fetch_sec_json(SEC_TICKERS_URL, sec_user_agent, 4 * 1024 * 1024)
        if error:
            lookup_status = "SEC lookup unavailable"
            evidence.append({"type": "unavailable", "detail": error, "source": SEC_TICKERS_SOURCE})
        else:
            wanted = _normalize_company_name(name)
            for record in tickers.values():
                if _normalize_company_name(record.get("title", "")) == wanted:
                    company_record = record
                    cik = f"{int(record['cik_str']):010d}"
                    ticker = record.get("ticker")
                    break
            if company_record:
                lookup_status = "SEC-listed issuer record found; identity and legal registration are not independently verified"
                evidence.append({
                    "type": "official_record",
                    "detail": f"Exact company-name match in the SEC issuer ticker file (CIK {cik}, ticker {ticker}). This is an issuer index, not proof of company legitimacy.",
                    "source": SEC_TICKERS_URL,
                })
                facts_url = SEC_FACTS_URL.format(cik=cik)
                company_facts, facts_error = _fetch_sec_json(facts_url, sec_user_agent, 20 * 1024 * 1024)
                if facts_error:
                    evidence.append({"type": "unavailable", "detail": facts_error, "source": facts_url})
                else:
                    observations = _employee_facts(company_facts)
                    if observations:
                        latest = max(observations, key=lambda item: (item.get("period_end") or "", item["filed"]))
                        employees = {
                            "reported_count": latest["count"],
                            "reporting_date": latest.get("period_end") or latest["filed"],
                            "filed_date": latest["filed"],
                            "filing_type": latest["form"],
                            "source": "SEC companyfacts (DEI EntityNumberOfEmployees)",
                            "source_url": facts_url,
                            "scope_note": "Reported employee count; the filing fact does not independently confirm whether the figure is worldwide.",
                        }
                        growth = _growth_history(observations)
                        evidence.append({
                            "type": "official_fact",
                            "detail": f"SEC filing reported {latest['count']:,} employees for period {employees['reporting_date']} (filed {latest['filed']}); global scope was not confirmed.",
                            "source": facts_url,
                        })
                    else:
                        employees["source"] = "SEC companyfacts was checked; no standard employee-count fact was available."
            else:
                lookup_status = "No exact company-name match in the SEC issuer ticker file"
                evidence.append({
                    "type": "unavailable",
                    "detail": "The SEC issuer list only covers SEC filers; no match does not establish that a company is fake or unregistered.",
                    "source": SEC_TICKERS_URL,
                })
    else:
        evidence.append({
            "type": "unavailable",
            "detail": "Official SEC lookup is not configured. Set TRUSTCHECK_SEC_USER_AGENT to a descriptive name and contact email to enable it.",
            "source": SEC_TICKERS_SOURCE,
        })

    website_result = None
    if website:
        try:
            website_result = website_authenticity(website)
        except ValueError as error:
            raise ValueError(f"Company website URL: {error}") from None

    size = "Not publicly available"
    if employees["reported_count"] is not None:
        count = employees["reported_count"]
        size = (
            "Small" if count < 50 else
            "Medium" if count < 250 else
            "Large" if count < 1000 else
            "Enterprise"
        )
        evidence.append({
            "type": "derived",
            "detail": f"Company size is an estimate based on a ScamShield rule ({count:,} reported employees); this is not an official company classification.",
            "source": employees["source_url"],
        })

    score = website_result["risk_score"] if website_result else 0
    if website_result:
        evidence.extend(website_result["suspicious_patterns"])
    return {
        "risk_score": score,
        "risk_level": _level(score),
        "verification_status": lookup_status,
        "company": {
            "search_name": name,
            "matched_name": company_record.get("title") if company_record else None,
            "cik": cik,
            "ticker": ticker,
            "official_website": "Unable to verify from the configured official source",
            "registration_information": "SEC issuer record only" if company_record else "Unable to verify",
            "contact_information": "Not publicly available",
            "employee_count_worldwide": "Unable to verify global scope",
            "employees": employees,
            "employees_in_india": "Not publicly available",
            "employee_count_by_country": "Not publicly available",
            "company_size": size,
            "employee_growth_3_to_5_years": growth if growth else "Not publicly available",
            "current_job_openings": "Not publicly available",
            "headquarters": "Not publicly available",
            "office_locations": "Not publicly available",
        },
        "website_check": website_result,
        "suspicious_patterns": evidence,
        "supporting_evidence": evidence,
        "recommendations": [
            "Confirm registration with the relevant government registry for the company's jurisdiction.",
            "Use contact details published on a source you reached independently, not those in an unsolicited message.",
            "A record or low warning score is not a guarantee that a company or website is safe.",
        ],
        "data_limits": [
            "No company website is guessed from the company name.",
            "LinkedIn profile counts, country-level employee figures, vacancies, headquarters and office totals require a source not configured here.",
        ],
    }


def check_shopping_offer(
    url,
    payment_text="",
    product_name=None,
    original_price=None,
    offer_price=None,
    marketplace_name=None,
    amazon_config=None,
):
    if not isinstance(payment_text, str) or len(payment_text) > 3000:
        raise ValueError("Offer/payment text must be 3,000 characters or fewer.")
    if _contains_secret_value(payment_text):
        raise ValueError("Remove any password, one-time code, UPI PIN or banking credential before checking.")
    url_result, parsed, host = _checked_url(url)
    marketplace = _marketplace_for(host)
    evidence = []
    score = url_result["score"]
    if marketplace:
        evidence.append({"type": "indicator", "detail": f"The hostname matches a recognized {marketplace} domain."})
    else:
        score += 25
        evidence.append({
            "type": "warning",
            "detail": "The hostname does not match a recognized Amazon, Flipkart, Myntra or Meesho domain.",
        })
    redirect_evidence = _redirect_evidence(parsed, host)
    evidence.extend(redirect_evidence)
    score += 20 * len(redirect_evidence)
    payment_score, payment_evidence = _payment_indicators(payment_text)
    score += payment_score
    evidence.extend(payment_evidence)

    supplied_product = product_name.strip() if isinstance(product_name, str) else ""
    if supplied_product and not 2 <= len(supplied_product) <= 160:
        raise ValueError("Product name must be between 2 and 160 characters.")
    discount_result = None
    if original_price not in (None, "") or offer_price not in (None, ""):
        if original_price in (None, "") or offer_price in (None, ""):
            raise ValueError("Enter both original price and offer price, or leave both blank.")
        discount_result = check_discount(supplied_product or "Entered product", original_price, offer_price)
        score += discount_result["risk_score"]
        evidence.extend(discount_result["suspicious_patterns"])

    path_segments = [unquote(segment).replace("-", " ").replace("_", " ") for segment in parsed.path.split("/") if segment]
    product_hint = None
    for marker in ("dp", "gp", "product", "p"):
        if marker in [segment.casefold() for segment in path_segments]:
            marker_index = [segment.casefold() for segment in path_segments].index(marker)
            if marker_index > 0:
                product_hint = path_segments[marker_index - 1][:160]
            break
    marketplace_domain = _marketplace_domain_for(host, marketplace) if marketplace else None
    website_availability, website_availability_source = _marketplace_site_status(marketplace_domain)
    if marketplace_domain:
        evidence.append({
            "type": "availability_check",
            "detail": f"Marketplace homepage check: {website_availability} The submitted product URL and any redirects were not opened.",
            "source": website_availability_source,
        })
    product_result = _marketplace_product_result(
        marketplace,
        marketplace_domain,
        parsed,
        amazon_config or {},
    )
    provider_evidence = product_result.pop("supporting_evidence")
    if marketplace == "Amazon":
        data_limits = [
            "Amazon product and current-offer facts require configured Creators API access and a supported ASIN URL.",
            "Seller display names do not prove legal identity; seller ratings and review counts are not provided.",
            "Historical prices, cross-marketplace prices and coupon-code validity are not connected.",
        ]
    elif marketplace:
        data_limits = [f"No authorized product, seller or offer API is connected for {marketplace}."]
    else:
        data_limits = ["The marketplace could not be matched to a recognized official domain; no API lookup was attempted."]
    data_limits.append(
        "Only the fixed official marketplace homepage is checked for availability; the submitted product URL is not fetched."
    )
    return _risk_result(
        score,
        evidence,
        [
            "Only the allowlisted marketplace homepage is checked for availability; the submitted product URL and redirects are not opened.",
            "Complete payment only through the marketplace's official checkout; do not send money to personal accounts.",
            "Confirm price, seller and product details directly in the official marketplace app or website before purchasing.",
        ],
        marketplace=marketplace or "Unable to verify",
        marketplace_domain_status="Recognized domain" if marketplace else "Unable to verify",
        website_availability=website_availability,
        website_availability_source=website_availability_source,
        marketplace_name_entered=(
            marketplace_name.strip()[:120]
            if isinstance(marketplace_name, str) and marketplace_name.strip()
            else "Not provided"
        ),
        product_name_hint=supplied_product or product_hint,
        product_name_hint_status=(
            "User-entered; not independently verified" if supplied_product else
            "Derived from URL path only; not verified" if product_hint else
            "Not available in URL"
        ),
        original_price=discount_result["original_price"] if discount_result else "Not provided",
        price=discount_result["discounted_price"] if discount_result else "Unable to verify",
        discount_percentage=discount_result["discount_percentage"] if discount_result else "Not calculated",
        price_source="User-entered; not independently verified" if discount_result else "Unable to verify",
        price_comparison="Not connected (no authorized cross-store or historical-price APIs configured).",
        user_entered_discount_percentage=discount_result["discount_percentage"] if discount_result else "Not calculated",
        supporting_evidence=provider_evidence,
        offer_confirmation=product_result["official_offer_status"],
        redirect_check="Suspicious external redirect parameter found" if redirect_evidence else "No redirect parameter was followed",
        data_limits=data_limits,
        **product_result,
    )


def check_job_offer(offer_text, url=None, company_name=None, language="en"):
    if not isinstance(offer_text, str) or not offer_text.strip():
        raise ValueError("Enter the job or internship offer text to review.")
    if len(offer_text) > 5000:
        raise ValueError("Job offer text must be 5,000 characters or fewer.")
    message_result = analyze_message(offer_text, channel="job", language=language)
    evidence = (
        [{"type": "warning" if "job" in message_result["detected_categories"] else "indicator", "detail": message_result["explanation"]}]
        if message_result["score"]
        else []
    )
    url_result = None
    score = message_result["score"]
    if url:
        url_result = website_authenticity(url)
        score += url_result["risk_score"]
        evidence.extend(url_result["suspicious_patterns"])
    return _risk_result(
        score,
        evidence,
        [
            "Verify the employer and vacancy on a company website reached independently.",
            "Do not pay application, interview, training or equipment fees to obtain a job.",
            "Do not share OTPs, passwords, banking PINs or identity documents before confirming the employer.",
        ],
        company_name=company_name.strip() if isinstance(company_name, str) and company_name.strip() else "Not provided",
        message_risk_score=message_result["score"],
        detected_categories=message_result["detected_categories"],
        website_check=url_result,
        verification_status="Rule-based indicators; employer and vacancy not independently verified",
    )


def check_discount(product_name, original_price, discounted_price):
    name = product_name.strip() if isinstance(product_name, str) else ""
    if not 2 <= len(name) <= 160:
        raise ValueError("Enter a product name between 2 and 160 characters.")
    try:
        original = Decimal(str(original_price))
        discounted = Decimal(str(discounted_price))
    except (InvalidOperation, ValueError):
        raise ValueError("Enter valid numeric original and discounted prices.") from None
    if not original.is_finite() or not discounted.is_finite() or original <= 0 or discounted < 0:
        raise ValueError("Original price must be greater than zero and discounted price cannot be negative.")
    if original > Decimal("1000000000000") or discounted > Decimal("1000000000000"):
        raise ValueError("Prices are outside the supported range.")
    percentage = ((original - discounted) / original * 100).quantize(Decimal("0.01"))
    evidence = []
    score = 0
    if percentage >= 70:
        score = 25
        evidence.append({
            "type": "indicator",
            "detail": f"The entered discount is {percentage}%—an unusually large discount worth checking independently, not proof of fraud.",
        })
    if percentage < 0:
        score = 10
        evidence.append({
            "type": "indicator",
            "detail": "The discounted price is higher than the entered original price; the reference price may be stale or incorrect.",
        })
    return _risk_result(
        score,
        evidence,
        [
            "A discount percentage alone cannot establish fraud; compare the exact model and seller through official sources.",
            "The original and discounted prices are user-entered and were not independently verified.",
        ],
        product_name=name,
        original_price=str(original),
        discounted_price=str(discounted),
        discount_percentage=float(percentage),
        price_comparison="Unable to verify; no reliable cross-store price API is configured.",
        fraud_conclusion="No fraud conclusion is made from the percentage alone.",
    )


def check_seller(seller_name, marketplace_url, amazon_config=None):
    name = seller_name.strip() if isinstance(seller_name, str) else ""
    if not 2 <= len(name) <= 160:
        raise ValueError("Enter a seller name between 2 and 160 characters.")
    offer = check_shopping_offer(marketplace_url, amazon_config=amazon_config)
    evidence = list(offer["suspicious_patterns"])
    if re.search(r"\b(?:whatsapp|telegram|gift card|crypto|personal upi)\b", name, re.IGNORECASE):
        evidence.append({
            "type": "indicator",
            "detail": "The seller name mentions off-platform messaging or payment. Verify the seller through the marketplace.",
        })
    return _risk_result(
        offer["risk_score"] + (15 if len(evidence) > len(offer["suspicious_patterns"]) else 0),
        evidence,
        [
            "Ratings and reviews were not fetched; check the marketplace's seller page directly.",
            "Avoid moving conversations or payments off-platform.",
            "A seller name or marketplace domain match does not verify a specific seller.",
        ],
        seller_name=name,
        marketplace=offer["marketplace"],
        marketplace_domain_status=offer["marketplace_domain_status"],
        marketplace_api_status=offer["marketplace_api_status"],
        marketplace_seller_name=offer["seller"],
        seller_source=offer["product_source_url"] or offer["marketplace_api_source"],
        rating=offer["rating"],
        review_count=offer["review_count"],
        seller_identity=offer["seller_identity"],
        supporting_evidence=offer["supporting_evidence"],
        data_limits=offer["data_limits"],
    )


def check_social_ad(platform, ad_text, url=None, screenshot=None):
    platform = platform.strip().lower() if isinstance(platform, str) else ""
    ad_text = ad_text.strip() if isinstance(ad_text, str) else ""
    if platform not in {"instagram", "facebook", "whatsapp"}:
        raise ValueError("Choose Instagram, Facebook or WhatsApp.")
    if not ad_text and not url and screenshot is None:
        raise ValueError("Enter offer text, a URL or attach a screenshot.")
    if len(ad_text) > 3000:
        raise ValueError("Advertisement text must be 3,000 characters or fewer.")
    if _contains_secret_value(ad_text):
        raise ValueError("Remove any password, one-time code, UPI PIN or banking credential before checking.")

    evidence = []
    score = 0
    for pattern, points, detail in AD_WARNING_PATTERNS:
        if re.search(pattern, ad_text, re.IGNORECASE):
            score += points
            evidence.append({"type": "indicator", "detail": detail})
    if re.search(r"\b(?:free|giveaway|official|verified)\b", ad_text, re.IGNORECASE):
        for brand in KNOWN_BRANDS:
            if re.search(rf"\b{re.escape(brand)}\b", ad_text, re.IGNORECASE):
                score += 15
                evidence.append({
                    "type": "indicator",
                    "detail": f"The promotion uses the {brand.title()} name and should be confirmed through that brand's official channel.",
                })
                break

    url_result = None
    if url:
        url_result = website_authenticity(url)
        score += url_result["risk_score"]
        evidence.extend(url_result["suspicious_patterns"])

    image = {"status": "No screenshot uploaded; only supplied advertisement text was analyzed"}
    if screenshot is not None and screenshot.filename:
        content = screenshot.stream.read(UPLOAD_LIMIT + 1)
        if not content:
            raise ValueError("The uploaded screenshot is empty.")
        if len(content) > UPLOAD_LIMIT:
            raise ValueError("Screenshots must be 4 MB or smaller.")
        media_type = None
        if content.startswith(b"\x89PNG\r\n\x1a\n"):
            media_type = "image/png"
            if len(content) < 24 or content[12:16] != b"IHDR":
                raise ValueError("The PNG screenshot header is incomplete.")
            width = int.from_bytes(content[16:20], "big")
            height = int.from_bytes(content[20:24], "big")
            if width == 0 or height == 0 or width * height > 25_000_000:
                raise ValueError("Screenshot dimensions are invalid or exceed 25 megapixels.")
        elif content.startswith(b"\xff\xd8\xff") and content.endswith(b"\xff\xd9"):
            media_type = "image/jpeg"
        elif (
            len(content) >= 12
            and content[:4] == b"RIFF"
            and content[8:12] == b"WEBP"
            and int.from_bytes(content[4:8], "little") + 8 == len(content)
        ):
            media_type = "image/webp"
        if media_type is None:
            raise ValueError("Upload a valid PNG, JPEG or WebP screenshot. SVG and other file types are not accepted.")
        image = {
            "status": "Image signature and size validated; OCR/image-text analysis is unavailable.",
            "media_type": media_type,
            "bytes": len(content),
            "stored": False,
        }

    return _risk_result(
        score,
        evidence,
        [
            "Confirm promotions through the brand's verified profile or official website.",
            "Do not pay personal accounts or share passwords, one-time codes, UPI PINs or banking credentials.",
            "Screenshot contents are not OCR-processed; add the visible text and link for rule-based analysis.",
        ],
        platform=platform.title(),
        ad_text_analysis="Rule-based text analysis only",
        link_check=url_result,
        screenshot=image,
        offer_confirmation="Unable to verify through an official social-media or brand API.",
    )
