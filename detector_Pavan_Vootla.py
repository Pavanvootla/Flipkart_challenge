#!/usr/bin/env python3

import sys, csv, json, re, os

PHONE_RE = re.compile(r'(?:\D|^)(\d{10})(?:\D|$)')
AADHAR_RE = re.compile(r'(?:\D|^)(\d{4}\s?\d{4}\s?\d{4})(?:\D|$)')
PASSPORT_RE = re.compile(r'(?:\\b)([A-Z]{1}[0-9]{7})(?:\\b)', re.I)
EMAIL_RE = re.compile(r'([a-zA-Z0-9_.+-]+)@([a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+)')
UPI_RE = re.compile(r'([a-zA-Z0-9.\\-]{2,})@([a-zA-Z0-9]{2,})')
PIN_RE = re.compile(r'\\b(\\d{6})\\b')
IPV4_RE = re.compile(r'\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b')
NAME_WORD_RE = re.compile(r'^[A-Z][a-z]+$')

def mask_phone(p):
    digits = re.sub(r'\\D','', p)
    if len(digits) != 10:
        return "[REDACTED_PII]"
    return digits[:2] + "XXXXXX" + digits[-2:]

def mask_aadhar(a):
    digits = re.sub(r'\\D','', a)
    if len(digits) != 12:
        return "[REDACTED_PII]"
    return digits[:4] + " XXXX " + digits[-4:]

def mask_passport(p):
    m = re.match(r'([A-Za-z])(\\d{7})', p)
    if not m:
        return "[REDACTED_PII]"
    return m.group(1) + "XXXXXX" + m.group(2)[-1]

def mask_email(e):
    m = EMAIL_RE.search(e)
    if not m:
        return "[REDACTED_PII]"
    local, domain = m.group(1), m.group(2)
    if len(local) <=2:
        masked_local = local[0] + "X"
    else:
        masked_local = local[:2] + "X"*(len(local)-2)
    return masked_local + "@" + domain

def mask_upi(u):
    m = UPI_RE.search(u)
    if not m:
        return "[REDACTED_PII]"
    user, bank = m.group(1), m.group(2)
    if len(user) <=2:
        mu = user[0] + "X"
    else:
        mu = user[:2] + "X"*(len(user)-2)
    return mu + "@" + bank

def mask_name(n):
    parts = n.split()
    masked = []
    for p in parts:
        if len(p) == 1:
            masked.append(p)
        else:
            masked.append(p[0] + "X"*(len(p)-1))
    return " ".join(masked)

def mask_ip(ip):
    if IPV4_RE.search(ip):
        parts = ip.split('.')
        if len(parts)==4:
            parts[-1] = 'XXX'
            return '.'.join(parts)
    return "[REDACTED_PII]"

def detect_and_redact(record_json):
    out = dict(record_json)
    standalone = False
    combinatorial_flags = {
        'name': False,
        'email': False,
        'address': False,
        'device_ip': False
    }

    phone = record_json.get('phone') or record_json.get('contact') or record_json.get('contact_number') or ''
    if phone and re.search(r'\\d', phone):
        m = PHONE_RE.search(phone)
        if m:
            standalone = True
            out['phone'] = mask_phone(phone)

    aadhar = record_json.get('aadhar') or ''
    if aadhar and AADHAR_RE.search(aadhar):
        standalone = True
        out['aadhar'] = mask_aadhar(aadhar)

    passport = record_json.get('passport') or ''
    if passport and PASSPORT_RE.search(passport):
        standalone = True
        out['passport'] = mask_passport(passport)

    upi = record_json.get('upi_id') or record_json.get('upi') or ''
    if upi and UPI_RE.search(upi):
        standalone = True
        out['upi_id'] = mask_upi(upi)

    name = record_json.get('name') or ""
    first = record_json.get('first_name') or ""
    last = record_json.get('last_name') or ""
    full_name_present = False
    if first and last:
        full_name_present = True
        combinatorial_flags['name'] = True
        out['first_name'] = mask_name(first)
        out['last_name'] = mask_name(last)
    else:
        if name and len(name.split())>=2:
            combinatorial_flags['name'] = True
            full_name_present = True
            out['name'] = mask_name(name)

    email = record_json.get('email') or ""
    if email and EMAIL_RE.search(email):
        combinatorial_flags['email'] = True
        out['email'] = mask_email(email)

    address = record_json.get('address') or ""
    city = record_json.get('city') or ""
    pin = record_json.get('pin_code') or record_json.get('pin') or ""
    address_has_pin = False
    if pin and PIN_RE.search(str(pin)):
        address_has_pin = True
    if address and city and address_has_pin:
        combinatorial_flags['address'] = True
        masked_pin = PIN_RE.sub(lambda m: m.group(1)[:2] + "XXX" , str(pin))
        out['address'] = "[REDACTED_PII_ADDRESS]"
        out['pin_code'] = masked_pin

    ip = record_json.get('ip_address') or record_json.get('device_id') or ""
    if ip and IPV4_RE.search(ip):
        out['ip_address'] = mask_ip(ip)
        combinatorial_flags['device_ip'] = True
    elif ip and len(str(ip))>0:
        out['device_id'] = "[REDACTED_DEVICE]" if 'device_id' in record_json else out.get('device_id', out.get('ip_address', ''))

    is_pii = False
    if standalone:
        is_pii = True
    else:
        count = sum(1 for v in combinatorial_flags.values() if v)
        if count >= 2:
            is_pii = True

    for k,v in list(out.items()):
        if isinstance(v, str):
            if PHONE_RE.search(v):
                out[k] = PHONE_RE.sub(lambda m: mask_phone(m.group(1)), v)
            if EMAIL_RE.search(v):
                out[k] = EMAIL_RE.sub(lambda m: mask_email(m.group(0)), v)

    return out, is_pii

def process_csv(inpath, outpath):
    with open(inpath, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        rows_out = []
        for r in reader:
            rid = r.get('record_id') or r.get('id') or ''
            dj = r.get('Data_json') or r.get('data_json') or r.get('data') or ''
            parsed = {}
            if isinstance(dj, str):
                try:
                    parsed = json.loads(dj)
                except Exception:
                    parsed = {}
            elif isinstance(dj, dict):
                parsed = dj
            for k in r:
                if k not in ('record_id','Data_json','data_json','data') and r[k].strip()!='':
                    if k not in parsed:
                        parsed[k] = r[k]
            redacted, is_pii = detect_and_redact(parsed)
            rows_out.append({'record_id': rid, 'redacted_data_json': json.dumps(redacted, ensure_ascii=False), 'is_pii': str(is_pii)})
    with open(outpath, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=['record_id','redacted_data_json','is_pii'])
        w.writeheader()
        for rr in rows_out:
            w.writerow(rr)

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python3 detector_Pavan_Vootla.py iscp_pii_dataset.csv")
        sys.exit(1)
    inp = sys.argv[1]
    out = 'redacted_output_Pavan_Vootla.csv'
    process_csv(inp, out)
    print("Wrote:", out)
