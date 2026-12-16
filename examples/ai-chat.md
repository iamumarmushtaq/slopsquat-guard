# Saved answer from an AI coding assistant

Sure! To parse the PDF invoices and send them to Slack, install these:

```bash
pip install requests pdfplumber slack-sdk-helpers invoice-ocr-tools
npm install expresss axios
```

Then:

```python
import requests
import pdfplumber
from invoice_ocr_tools import extract_totals
import os, json
```
