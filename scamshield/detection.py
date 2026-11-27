import ipaddress
import re
from urllib.parse import urlsplit


_MESSAGE_RULES = [
    (r"\b(?:urgent|immediately|act now|within \d+ hours?|final warning|account suspended)\b", 20, "urgency"),
    (r"\b(?:password|passcode|one[- ]time code|otp|pin|recovery phrase)\b", 25, "secret"),
    (r"\b(?:bank|payment|wire transfer|gift cards?|crypto(?:currency)?|bitcoin|upi)\b", 15, "payment"),
    (r"\b(?:verify|unlock|confirm|restore|claim|prize|winner|refund)\b", 12, "lure"),
    (r"\b(?:click|tap|open) (?:the )?(?:link|attachment|button)\b", 15, "link"),
    (r"\b(?:suspended|locked|blocked|unusual activity)\b", 12, "account"),
    (r"\b(?:social security|national insurance|card number|cvv)\b", 20, "identity"),
    (r"\b(?:job|internship|employment|recruitment|placement).{0,35}\b(?:registration|processing|training|security)\s+fee\b|\b(?:registration|processing|training)\s+fee\b.{0,35}\b(?:job|internship|employment|recruitment|placement)\b", 25, "job"),
    (r"\b(?:guaranteed returns?|double your money|risk[- ]free investment|fixed daily profit)\b", 20, "investment"),
    (r"\b(?:lottery winner|won a prize|claim your winnings|jackpot)\b", 15, "lottery"),
]
_LOCALIZED_RULES = {
    "hi": [
        (r"(?:तुरंत|तत्काल|अभी|जल्दी|अंतिम चेतावनी|खाता बंद|खाता निलंबित)", 20, "urgency"),
        (r"(?:पासवर्ड|ओटीपी|एक बार का कोड|पिन|रिकवरी कोड)", 25, "secret"),
        (r"(?:बैंक|भुगतान|पैसे भेजें|यूपीआई|उपहार कार्ड|क्रिप्टो)", 15, "payment"),
        (r"(?:सत्यापित करें|खोलें|दावा करें|इनाम|लॉटरी|विजेता|रिफंड)", 12, "lure"),
        (r"(?:लिंक पर क्लिक|लिंक खोलें|यहां क्लिक करें)", 15, "link"),
        (r"(?:नौकरी|इंटर्नशिप|भर्ती).{0,35}(?:शुल्क|फीस|जमा राशि)|(?:शुल्क|फीस|जमा राशि).{0,35}(?:नौकरी|इंटर्नशिप|भर्ती)", 25, "job"),
        (r"(?:गारंटीड रिटर्न|पैसा दोगुना|बिना जोखिम निवेश|निश्चित लाभ)", 20, "investment"),
        (r"(?:लॉटरी विजेता|इनाम जीता|जैकपॉट|जीत की राशि)", 15, "lottery"),
    ],
    "te": [
        (r"(?:తక్షణం|వెంటనే|అత్యవసరం|చివరి హెచ్చరిక|ఖాతా నిలిపివేయబడింది)", 20, "urgency"),
        (r"(?:పాస్‌వర్డ్|ఓటిపి|వన్ టైమ్ కోడ్|పిన్|రహస్య కోడ్)", 25, "secret"),
        (r"(?:బ్యాంక్|చెల్లింపు|డబ్బు పంపండి|యూపీఐ|బహుమతి కార్డ్|క్రిప్టో)", 15, "payment"),
        (r"(?:ధృవీకరించండి|తెరవండి|క్లెయిమ్ చేయండి|బహుమతి|లాటరీ|విజేత|రీఫండ్)", 12, "lure"),
        (r"(?:లింక్‌పై క్లిక్|లింక్ తెరవండి|ఇక్కడ క్లిక్ చేయండి)", 15, "link"),
        (r"(?:ఉద్యోగం|ఇంటర్న్‌షిప్|నియామకం).{0,35}(?:ఫీజు|రుసుము|డిపాజిట్)|(?:ఫీజు|రుసుము|డిపాజిట్).{0,35}(?:ఉద్యోగం|ఇంటర్న్‌షిప్|నియామకం)", 25, "job"),
        (r"(?:గ్యారంటీ రాబడి|డబ్బు రెట్టింపు|రిస్క్ లేని పెట్టుబడి|నిశ్చిత లాభం)", 20, "investment"),
        (r"(?:లాటరీ విజేత|బహుమతి గెలిచారు|జాక్‌పాట్|విజయ నగదు)", 15, "lottery"),
    ],
}
_EXPLANATIONS = {
    "en": {
        "urgency": "Uses urgency to pressure a quick decision.",
        "secret": "Mentions credentials or codes that must never be shared.",
        "payment": "Mentions payment or financial terms commonly abused in scams.",
        "lure": "Uses account, reward or refund language to prompt a response.",
        "link": "Directs you to open a link or attachment.",
        "account": "Claims an account is locked, suspended or under unusual activity.",
        "identity": "Mentions sensitive identity or payment-card information.",
        "job": "A job-related fee request is a warning sign; legitimate employers generally do not charge candidates to apply.",
        "investment": "Promises unusually certain or high investment returns.",
        "lottery": "Claims of unexpected winnings should be verified independently; do not pay a release fee.",
        "link_included": "Includes a URL; unexpected links should be checked independently.",
        "none": "No strong matching warning patterns were found, but automated checks can miss scams.",
    },
    "hi": {
        "urgency": "संदेश तुरंत कार्रवाई के लिए दबाव बनाता है।",
        "secret": "इसमें पासवर्ड या कोड का उल्लेख है; इन्हें कभी साझा न करें।",
        "payment": "इसमें भुगतान से जुड़े शब्द हैं जिनका घोटालों में दुरुपयोग हो सकता है।",
        "lure": "यह जवाब देने के लिए खाते, इनाम या रिफंड का लालच देता है।",
        "link": "यह लिंक या अटैचमेंट खोलने के लिए कहता है।",
        "account": "यह खाते के बंद या निलंबित होने का दावा करता है।",
        "identity": "इसमें संवेदनशील पहचान या कार्ड जानकारी का उल्लेख है।",
        "job": "नौकरी के लिए शुल्क मांगना चेतावनी का संकेत है; आवेदन करने के लिए पहले भुगतान न करें।",
        "investment": "यह निवेश पर असामान्य रूप से निश्चित या अधिक रिटर्न का वादा करता है।",
        "lottery": "अप्रत्याशित इनाम की स्वतंत्र रूप से पुष्टि करें; इनाम जारी कराने के लिए शुल्क न दें।",
        "link_included": "संदेश में लिंक है; अनपेक्षित लिंक की स्वतंत्र रूप से जांच करें।",
        "none": "कोई मजबूत चेतावनी संकेत नहीं मिला, लेकिन स्वचालित जांच सभी घोटाले नहीं पहचान सकती।",
    },
    "te": {
        "urgency": "ఈ సందేశం త్వరగా చర్య తీసుకోవాలని ఒత్తిడి చేస్తోంది.",
        "secret": "పాస్‌వర్డ్ లేదా కోడ్ ప్రస్తావన ఉంది; వాటిని ఎవరితోనూ పంచుకోవద్దు.",
        "payment": "మోసాల్లో దుర్వినియోగమయ్యే చెల్లింపు పదాలు ఉన్నాయి.",
        "lure": "ప్రతిస్పందన కోసం ఖాతా, బహుమతి లేదా రీఫండ్‌ను ప్రలోభంగా చూపిస్తోంది.",
        "link": "లింక్ లేదా అటాచ్‌మెంట్ తెరవమని చెబుతోంది.",
        "account": "ఖాతా లాక్ లేదా నిలిపివేత గురించి दावा చేస్తోంది.",
        "identity": "సున్నితమైన గుర్తింపు లేదా కార్డ్ సమాచారం ప్రస్తావన ఉంది.",
        "job": "ఉద్యోగం కోసం ఫీజు అడగడం హెచ్చరిక సంకేతం; దరఖాస్తు కోసం ముందుగా చెల్లించవద్దు.",
        "investment": "అసాధారణంగా ఖచ్చితమైన లేదా అధిక పెట్టుబడి లాభాలను వాగ్దానం చేస్తోంది.",
        "lottery": "అనుకోని బహుమతిని స్వతంత్రంగా ధృవీకరించండి; విడుదల ఫీజు చెల్లించవద్దు.",
        "link_included": "సందేశంలో URL ఉంది; అనుకోని లింక్‌ను విడిగా తనిఖీ చేయండి.",
        "none": "బలమైన హెచ్చరిక నమూనాలు కనిపించలేదు, అయినా ఆటోమేటిక్ తనిఖీలు మోసాలను తప్పించవచ్చు.",
    },
}
_RECOMMENDATIONS = {
    "en": [
        "Do not reply, open attachments or use links until you verify the sender independently.",
        "Never share passwords, one-time codes, recovery phrases or banking PINs.",
        "Contact the organization through its official website or a trusted phone number.",
    ],
    "hi": [
        "प्रेषक की स्वतंत्र पुष्टि करने से पहले जवाब न दें और लिंक या अटैचमेंट न खोलें।",
        "पासवर्ड, OTP, रिकवरी वाक्यांश या बैंकिंग PIN कभी साझा न करें।",
        "संस्था से उसकी आधिकारिक वेबसाइट या विश्वसनीय फोन नंबर से संपर्क करें।",
    ],
    "te": [
        "పంపిన వ్యక్తిని స్వతంత్రంగా నిర్ధారించే వరకు ప్రత్యుత్తరం ఇవ్వకండి; లింకులు తెరవకండి.",
        "పాస్‌వర్డ్‌లు, OTPలు, రికవరీ పదాలు లేదా బ్యాంకింగ్ PINలు పంచుకోవద్దు.",
        "సంస్థను దాని అధికారిక వెబ్‌సైట్ లేదా నమ్మకమైన ఫోన్ నంబర్ ద్వారా సంప్రదించండి.",
    ],
}
_URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "rb.gy"}
_SUSPICIOUS_TLDS = {"zip", "mov", "click", "top", "work", "country", "gq", "tk"}
_BRAND_WORDS = {"paypal", "microsoft", "apple", "amazon", "google", "netflix", "bank"}
_SECRET_VALUE_PATTERN = re.compile(
    r"\b(?:otp|one[- ]time (?:code|password)|upi pin|banking pin|cvv|password)\b\s*(?:is|:|=|-)\s*\S+",
    re.IGNORECASE,
)
_UNSEPARATED_CODE_PATTERN = re.compile(
    r"\b(?:otp|one[- ]time (?:code|password)|upi pin|banking pin|cvv)\s+\d{3,8}\b",
    re.IGNORECASE,
)


def contains_sensitive_secret(text):
    return bool(_SECRET_VALUE_PATTERN.search(text) or _UNSEPARATED_CODE_PATTERN.search(text))


def _level(score):
    if score >= 65:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def analyze_message(message, channel="message", language="en"):
    if not isinstance(message, str) or not message.strip():
        raise ValueError("Enter a message to analyze.")
    if len(message) > 5000:
        raise ValueError("Messages must be 5,000 characters or fewer.")
    if contains_sensitive_secret(message):
        raise ValueError("Remove any password, OTP value, UPI PIN or banking credential before checking.")
    if language not in _EXPLANATIONS:
        raise ValueError("Choose English, Hindi or Telugu for message analysis.")
    if channel not in {"message", "sms", "whatsapp", "email", "advertisement", "job"}:
        raise ValueError("Choose a supported message channel.")

    text = message.strip()
    lowered = text.lower()
    score = 0
    matched = []
    reasons = []
    categories = []
    rules = _MESSAGE_RULES + _LOCALIZED_RULES.get(language, [])
    for pattern, points, category in rules:
        if re.search(pattern, lowered):
            score += points
            matched.extend(match.group(0) for match in re.finditer(pattern, lowered))
            categories.append(category)
            explanation = _EXPLANATIONS[language][category]
            if explanation not in reasons:
                reasons.append(explanation)

    links = re.findall(r"https?://\S+|www\.\S+", lowered)
    if links:
        score += min(20, len(links) * 10)
        matched.append("URL link included")
        categories.append("link")
        reasons.append(_EXPLANATIONS[language]["link_included"])

    score = min(score, 100)
    recommendations = [
        *_RECOMMENDATIONS[language],
    ]
    if score < 30:
        reasons.append(_EXPLANATIONS[language]["none"])
    return {
        "score": score,
        "level": _level(score),
        "suspicious_words": list(dict.fromkeys(matched))[:10],
        "explanation": " ".join(reasons),
        "recommendations": recommendations,
        "language": language,
        "channel": channel,
        "detected_categories": list(dict.fromkeys(categories)),
    }


def analyze_url(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Enter a website URL to check.")
    if len(value) > 2048:
        raise ValueError("URLs must be 2,048 characters or fewer.")
    raw = value.strip()
    candidate = raw if "://" in raw else "https://" + raw
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        if parsed.scheme not in {"http", "https"} or not hostname:
            raise ValueError
        if parsed.username is not None or parsed.password is not None:
            raise ValueError
        port = parsed.port
    except (ValueError, UnicodeError):
        raise ValueError("Enter a valid http or https website URL without embedded credentials.") from None

    host = hostname.rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("Enter a valid http or https website URL without embedded credentials.") from None
        labels = host.split(".")
        if (
            len(host) > 253
            or len(labels) < 2
            or any(
                not label
                or len(label) > 63
                or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                for label in labels
            )
        ):
            raise ValueError("Enter a valid http or https website URL without embedded credentials.")
    labels = host.split(".")
    score = 0
    reasons = []
    suspicious = []

    if parsed.scheme != "https":
        score += 15
        reasons.append("The link uses HTTP, so its connection is not encrypted in transit.")
    if is_ip:
        score += 25
        suspicious.append("IP-address host")
        reasons.append("The hostname is a raw IP address rather than a recognizable domain.")
    if host in _URL_SHORTENERS:
        score += 25
        suspicious.append("URL shortener")
        reasons.append("A URL shortener hides the final destination.")
    if labels[-1] in _SUSPICIOUS_TLDS:
        score += 20
        suspicious.append("." + labels[-1] + " domain ending")
        reasons.append("This domain ending is frequently abused and deserves extra scrutiny.")
    if len(labels) >= 5:
        score += 15
        suspicious.append("many subdomains")
        reasons.append("The hostname contains an unusually large number of subdomains.")
    if "xn--" in host:
        score += 25
        suspicious.append("internationalized/punycode domain")
        reasons.append("The domain uses punycode, which can obscure lookalike characters.")
    if re.search(r"\d{5,}", host):
        score += 10
        suspicious.append("long number in hostname")
        reasons.append("The hostname contains a long numeric sequence.")
    for brand in _BRAND_WORDS:
        if brand in host and not (host == brand + ".com" or host.endswith("." + brand + ".com")):
            score += 20
            suspicious.append(f"brand-like name: {brand}")
            reasons.append(f"The hostname includes the brand-like term “{brand}” outside its usual domain.")
            break
    if port and port not in {80, 443}:
        score += 10
        suspicious.append("unusual port")
        reasons.append("The URL specifies an uncommon network port.")
    if parsed.query and len(parsed.query) > 180:
        score += 5
        suspicious.append("long query string")
        reasons.append("The URL contains a long query string.")

    score = min(score, 100)
    if not reasons:
        reasons.append("No strong suspicious URL patterns were found; this is not proof the destination is safe.")
    return {
        "url": candidate,
        "score": score,
        "level": _level(score),
        "https": parsed.scheme == "https",
        "suspicious_patterns": list(dict.fromkeys(suspicious)),
        "explanation": " ".join(reasons),
        "recommendations": [
            "Do not enter passwords, payment details or one-time codes on a page reached from an unexpected message.",
            "Check the exact hostname and navigate to important services through a bookmark or official app.",
            "This rule-based check does not visit the URL and cannot guarantee a site is safe.",
        ],
    }
