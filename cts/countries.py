"""Country codes and names for the country a firewall logged beside an address.

Palo Alto traffic and threat logs carry a Source Country and Destination Country (syslog fields
srcloc / dstloc). PAN-OS 11 writes the country's name there (United States), in syslog lines and CSV
exports alike; other versions and log forwarders may write the two-letter ISO 3166 code (US). Both
are read. Private addresses get a range instead of a country (10.0.0.0-10.255.255.255). The firewall's answer comes first; for outside addresses
it gave none, ipinfo.py fills the country from a local IPinfo Lite file.

Names: ISO 3166-1 alpha-2 codes from the tz database's iso3166.tab (public domain), with common
English short names.
"""
from __future__ import annotations

import re
import unicodedata

NAMES = {
    "AD": "Andorra", "AE": "United Arab Emirates", "AF": "Afghanistan", "AG": "Antigua and Barbuda",
    "AI": "Anguilla", "AL": "Albania", "AM": "Armenia", "AO": "Angola", "AQ": "Antarctica", "AR": "Argentina",
    "AS": "American Samoa", "AT": "Austria", "AU": "Australia", "AW": "Aruba", "AX": "Åland Islands",
    "AZ": "Azerbaijan", "BA": "Bosnia and Herzegovina", "BB": "Barbados", "BD": "Bangladesh", "BE": "Belgium",
    "BF": "Burkina Faso", "BG": "Bulgaria", "BH": "Bahrain", "BI": "Burundi", "BJ": "Benin",
    "BL": "Saint Barthélemy", "BM": "Bermuda", "BN": "Brunei", "BO": "Bolivia", "BQ": "Caribbean Netherlands",
    "BR": "Brazil", "BS": "Bahamas", "BT": "Bhutan", "BV": "Bouvet Island", "BW": "Botswana", "BY": "Belarus",
    "BZ": "Belize", "CA": "Canada", "CC": "Cocos (Keeling) Islands", "CD": "DR Congo",
    "CF": "Central African Republic", "CG": "Republic of the Congo", "CH": "Switzerland",
    "CI": "Côte d'Ivoire", "CK": "Cook Islands", "CL": "Chile", "CM": "Cameroon", "CN": "China",
    "CO": "Colombia", "CR": "Costa Rica", "CU": "Cuba", "CV": "Cape Verde", "CW": "Curaçao",
    "CX": "Christmas Island", "CY": "Cyprus", "CZ": "Czechia", "DE": "Germany", "DJ": "Djibouti",
    "DK": "Denmark", "DM": "Dominica", "DO": "Dominican Republic", "DZ": "Algeria", "EC": "Ecuador",
    "EE": "Estonia", "EG": "Egypt", "EH": "Western Sahara", "ER": "Eritrea", "ES": "Spain", "ET": "Ethiopia",
    "FI": "Finland", "FJ": "Fiji", "FK": "Falkland Islands", "FM": "Micronesia", "FO": "Faroe Islands",
    "FR": "France", "GA": "Gabon", "GB": "United Kingdom", "GD": "Grenada", "GE": "Georgia",
    "GF": "French Guiana", "GG": "Guernsey", "GH": "Ghana", "GI": "Gibraltar", "GL": "Greenland",
    "GM": "Gambia", "GN": "Guinea", "GP": "Guadeloupe", "GQ": "Equatorial Guinea", "GR": "Greece",
    "GS": "South Georgia and the South Sandwich Islands", "GT": "Guatemala", "GU": "Guam",
    "GW": "Guinea-Bissau", "GY": "Guyana", "HK": "Hong Kong", "HM": "Heard Island and McDonald Islands",
    "HN": "Honduras", "HR": "Croatia", "HT": "Haiti", "HU": "Hungary", "ID": "Indonesia", "IE": "Ireland",
    "IL": "Israel", "IM": "Isle of Man", "IN": "India", "IO": "British Indian Ocean Territory", "IQ": "Iraq",
    "IR": "Iran", "IS": "Iceland", "IT": "Italy", "JE": "Jersey", "JM": "Jamaica", "JO": "Jordan",
    "JP": "Japan", "KE": "Kenya", "KG": "Kyrgyzstan", "KH": "Cambodia", "KI": "Kiribati", "KM": "Comoros",
    "KN": "Saint Kitts and Nevis", "KP": "North Korea", "KR": "South Korea", "KW": "Kuwait",
    "KY": "Cayman Islands", "KZ": "Kazakhstan", "LA": "Laos", "LB": "Lebanon", "LC": "Saint Lucia",
    "LI": "Liechtenstein", "LK": "Sri Lanka", "LR": "Liberia", "LS": "Lesotho", "LT": "Lithuania",
    "LU": "Luxembourg", "LV": "Latvia", "LY": "Libya", "MA": "Morocco", "MC": "Monaco", "MD": "Moldova",
    "ME": "Montenegro", "MF": "Saint Martin", "MG": "Madagascar", "MH": "Marshall Islands",
    "MK": "North Macedonia", "ML": "Mali", "MM": "Myanmar", "MN": "Mongolia", "MO": "Macao",
    "MP": "Northern Mariana Islands", "MQ": "Martinique", "MR": "Mauritania", "MS": "Montserrat",
    "MT": "Malta", "MU": "Mauritius", "MV": "Maldives", "MW": "Malawi", "MX": "Mexico", "MY": "Malaysia",
    "MZ": "Mozambique", "NA": "Namibia", "NC": "New Caledonia", "NE": "Niger", "NF": "Norfolk Island",
    "NG": "Nigeria", "NI": "Nicaragua", "NL": "Netherlands", "NO": "Norway", "NP": "Nepal", "NR": "Nauru",
    "NU": "Niue", "NZ": "New Zealand", "OM": "Oman", "PA": "Panama", "PE": "Peru", "PF": "French Polynesia",
    "PG": "Papua New Guinea", "PH": "Philippines", "PK": "Pakistan", "PL": "Poland",
    "PM": "Saint Pierre and Miquelon", "PN": "Pitcairn Islands", "PR": "Puerto Rico", "PS": "Palestine",
    "PT": "Portugal", "PW": "Palau", "PY": "Paraguay", "QA": "Qatar", "RE": "Réunion", "RO": "Romania",
    "RS": "Serbia", "RU": "Russia", "RW": "Rwanda", "SA": "Saudi Arabia", "SB": "Solomon Islands",
    "SC": "Seychelles", "SD": "Sudan", "SE": "Sweden", "SG": "Singapore", "SH": "Saint Helena",
    "SI": "Slovenia", "SJ": "Svalbard and Jan Mayen", "SK": "Slovakia", "SL": "Sierra Leone",
    "SM": "San Marino", "SN": "Senegal", "SO": "Somalia", "SR": "Suriname", "SS": "South Sudan",
    "ST": "São Tomé and Príncipe", "SV": "El Salvador", "SX": "Sint Maarten", "SY": "Syria", "SZ": "Eswatini",
    "TC": "Turks and Caicos Islands", "TD": "Chad", "TF": "French Southern Territories", "TG": "Togo",
    "TH": "Thailand", "TJ": "Tajikistan", "TK": "Tokelau", "TL": "Timor-Leste", "TM": "Turkmenistan",
    "TN": "Tunisia", "TO": "Tonga", "TR": "Türkiye", "TT": "Trinidad and Tobago", "TV": "Tuvalu",
    "TW": "Taiwan", "TZ": "Tanzania", "UA": "Ukraine", "UG": "Uganda", "UM": "U.S. Minor Outlying Islands",
    "US": "United States", "UY": "Uruguay", "UZ": "Uzbekistan", "VA": "Vatican City",
    "VC": "Saint Vincent and the Grenadines", "VE": "Venezuela", "VG": "British Virgin Islands",
    "VI": "U.S. Virgin Islands", "VN": "Vietnam", "VU": "Vanuatu", "WF": "Wallis and Futuna", "WS": "Samoa",
    "YE": "Yemen", "YT": "Mayotte", "ZA": "South Africa", "ZM": "Zambia", "ZW": "Zimbabwe",
}

# Region codes PAN-OS (and older GeoIP data) use besides countries
NAMES.update({"EU": "European Union", "AP": "Asia/Pacific region", "XK": "Kosovo"})

# Other names firewalls write for a country (ISO long forms, older names, the tz database's names)
ALIASES = {
    "US": ["United States of America", "USA", "U.S.", "U.S.A."], "GB": ["Great Britain", "Britain", "Britain (UK)", "UK", "England"],
    "KR": ["Korea, Republic of", "Republic of Korea", "Korea (South)", "Korea South", "Korea"],
    "KP": ["Korea, Democratic People's Republic of", "Korea (North)", "Korea North", "DPRK"],
    "RU": ["Russian Federation"], "IR": ["Iran, Islamic Republic of", "Islamic Republic of Iran"],
    "VN": ["Viet Nam"], "SY": ["Syrian Arab Republic"], "LA": ["Lao People's Democratic Republic", "Lao PDR"],
    "TW": ["Taiwan, Province of China", "Taiwan (Province of China)"], "MD": ["Moldova, Republic of", "Republic of Moldova"],
    "TZ": ["Tanzania, United Republic of", "United Republic of Tanzania"], "BO": ["Bolivia, Plurinational State of"],
    "VE": ["Venezuela, Bolivarian Republic of"], "MK": ["Macedonia", "Macedonia, the Former Yugoslav Republic of"],
    "CD": ["Congo, the Democratic Republic of the", "Congo, Democratic Republic of the", "Democratic Republic of the Congo",
           "Congo (Dem. Rep.)", "Congo-Kinshasa"],
    "CG": ["Congo", "Congo (Rep.)", "Congo-Brazzaville"], "CZ": ["Czech Republic"], "TR": ["Turkey", "Turkiye"],
    "CI": ["Ivory Coast", "Cote d'Ivoire"], "CV": ["Cabo Verde", "Cape Verde"], "SZ": ["Swaziland", "Eswatini (Swaziland)"],
    "MM": ["Burma", "Myanmar (Burma)"], "TL": ["East Timor"], "BN": ["Brunei Darussalam"], "PS": ["Palestine, State of",
    "Palestinian Territory", "Palestinian Territory, Occupied"], "VA": ["Holy See", "Holy See (Vatican City State)", "Vatican"],
    "FM": ["Micronesia, Federated States of"], "HK": ["Hong Kong SAR"], "MO": ["Macau", "Macao SAR"],
    "LY": ["Libyan Arab Jamahiriya"], "AX": ["Aland Islands"], "CW": ["Curacao"], "RE": ["Reunion"],
    "BL": ["Saint Barthelemy", "St Barthelemy"], "MF": ["Saint Martin (French part)", "St Martin (French)"],
    "SX": ["Sint Maarten (Dutch part)", "St Maarten (Dutch)"], "FK": ["Falkland Islands (Malvinas)"],
    "VG": ["Virgin Islands, British", "Virgin Islands (UK)"], "VI": ["Virgin Islands, U.S.", "Virgin Islands (US)"],
    "UM": ["United States Minor Outlying Islands", "US minor outlying islands"], "AS": ["Samoa (American)"],
    "WS": ["Samoa (western)"], "BQ": ["Bonaire, Sint Eustatius and Saba", "Caribbean NL"],
    "ST": ["Sao Tome and Principe", "Sao Tome & Principe"], "PN": ["Pitcairn"], "CF": ["Central African Rep."],
    "TF": ["French S. Terr."], "TC": ["Turks & Caicos Is"], "VC": ["St Vincent"], "EU": ["Europe"],
    "AP": ["Asia/Pacific Region", "Asia Pacific"],
}


def _key(text: str) -> str:
    """A name folded for matching: no accents, case or punctuation; '&' is 'and', 'St' is 'Saint'."""
    t = "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))
    t = t.lower().replace("&", " and ")
    t = re.sub(r"[^a-z0-9]+", " ", t).strip()
    return re.sub(r"^st ", "saint ", t)


_BY_NAME = {}
for _code, _name in NAMES.items():
    _BY_NAME.setdefault(_key(_name), _code)
for _code, _names in ALIASES.items():
    for _name in _names:
        _BY_NAME.setdefault(_key(_name), _code)


def code(raw) -> str | None:
    """The two-letter code for what a firewall logged as an address's country, or None when it
    names no country: empty, a private address range (10.0.0.0-10.255.255.255), or a name this
    table does not know."""
    text = str(raw or "").strip().strip('"')
    if not text or any(ch.isdigit() for ch in text):      # empty, or a range of private addresses
        return None
    if len(text) == 2 and text.isalpha():
        up = text.upper()
        return up if up in NAMES else None
    return _BY_NAME.get(_key(text))


def name(cc: str) -> str:
    """The country's English name for a two-letter code (the code itself when it is unknown)."""
    return NAMES.get(cc, cc)


def label(raw) -> tuple[str, str] | None:
    """(key, name) for a logged country: the two-letter code and its name, or, for a name this
    table does not know, that name twice (shown as written, with no code). None: no country."""
    cc = code(raw)
    if cc:
        return cc, NAMES[cc]
    text = str(raw or "").strip().strip('"')
    if not text or any(ch.isdigit() for ch in text) or len(text) > 64:
        return None
    return text, text
