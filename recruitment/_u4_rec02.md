# SourceCodester Recruitment Management System using PHP/MySQL 1.0 /submit_application.php cover_letter= Stored Cross Site Scripting

# NAME OF AFFECTED PRODUCT(S)

- Recruitment Management System using PHP/MySQL

## Vendor Homepage

- https://www.sourcecodester.com/php/14473/recruitment-management-system-using-phpmysql-source-code.html

# AFFECTED AND/OR FIXED VERSION(S)

## submitter

- qwer1230011108

## Vulnerable File

- /submit_application.php (input) -> /admin/view_application.php:20 (execution)

## VERSION(S)

- 1.0 (current public download, 2026-12)

## Software Link

- https://www.sourcecodester.com/download-code?nid=14473

# PROBLEM TYPE

## Vulnerability Type

- Cross Site Scripting (Stored) — CWE-79

## Root Cause

- A stored Cross-Site Scripting vulnerability was found in the public application form of the 'Recruitment Management System using PHP/MySQL' project. The storage path applies `htmlentities()` to the cover letter, but the display path decodes it back with `html_entity_decode()` before echoing it raw — the storage-side escaping is completely neutralized:

```php
// admin_class.php save_application (storage)
$data .= ", cover_letter = '".htmlentities(str_replace("'","&#x2019;",$cover_letter))."' ";

// admin/view_application.php:20 (display)
<?php echo !empty($cover_letter) ? str_replace("\n","<br>",html_entity_decode($cover_letter)) : 'None'; ?>
```

The form submission endpoint `/admin/ajax.php?action=save_application` requires no authentication (it is the public application form target).

## Impact

- Any anonymous visitor submits an application whose cover letter executes attacker JavaScript in the browser of every staff member who opens the application view — session hijacking of the administrative account, theft of the applicant database (names, addresses, contacts, resumes), and phantom actions on the recruitment workflow.

# The submission form is public; execution occurs in the authenticated admin browser

# Vulnerability details and POC

## Vulnerability location:

- `cover_letter` parameter (POST, multipart) of the public application form

## Payload:

```
1. POST /admin/ajax.php?id=save_application (multipart, no session)
   cover_letter=<img src=x onerror=alert(document.domain)>  (+ form fields + resume file)
   -> {"1"} stored as &lt;img...&gt; (htmlentities)
2. GET /admin/view_application.php?id=<new id>
   -> cover letter rendered: <img src=x onerror=alert(document.domain)>   (raw, executes)
```

Local instance http://127.0.0.1:8166/ — all requests to 127.0.0.1 only. Transcript: `poc2.txt` (reproduce: `python -I _rms_store_poc.py` then `python -I _rms_xss2.py`).

## The following are screenshots of some specific information obtained from testing and running with the verification script:

```bash
    python -I _rms_xss2.py
```

![公网求职表单（真实系统页面，攻击入口）](img/f02-public-form.png)

# Suggested repair

1. **Escape on output:** render the cover letter with `htmlspecialchars()` at display time and never apply `html_entity_decode()` to stored user content.
2. **Input validation:** restrict cover letters to plain text length limits.
3. **Session-protect the workflow:** administrative views must authenticate and audit access to applicant data.
4. **Regular security audits** of encode/decode round-trips in the template family.
