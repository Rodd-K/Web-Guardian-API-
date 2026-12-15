"""The scanner modules.

    network.py        safe connections (the part that protects against SSRF)
    tls_check.py      Module 2: SSL/TLS certificate and protocol checks
    header_check.py   Module 3: HTTP security headers
    cookie_check.py   Module 4: cookies and information disclosure
    service.py        runs the modules and builds the final report
    models.py         the shapes of the reports and the scoring rules
"""
