'''Run once after install to see whether the URL model behaves sensibly.'''
from hookguard.models import URL_MODEL_ID, URL_PHISH_LABEL, url_classifier

SAMPLES = {
    'legit': ['https://www.google.com', 'https://github.com/login',
              'https://www.paypal.com/signin'],
    'phishy': ['http://paypal.com.secure-login.example.xyz/verify',
               'http://192.168.0.1/bank/login',
               'http://paypa1-account-verify.top/update'],
}

clf = url_classifier()
print('model:', URL_MODEL_ID)
print('id2label:', clf.model.config.id2label)
print('label treated as phishing:', URL_PHISH_LABEL)
for kind, urls in SAMPLES.items():
    for u in urls:
        out = clf(u)
        out = out[0] if out and isinstance(out[0], list) else out
        print()
        print(kind, u)
        print('    ' + ', '.join(f"{d['label']}={d['score']:.2f}" for d in out))
