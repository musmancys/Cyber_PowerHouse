# Cyber PowerHouse Detection Benchmark

Reproducible benchmark harness measuring true positives, false positives, precision, recall, and scan runtime across Cyber PowerHouse's built-in vulnerable and clean targets.

Run the benchmark locally:

```bash
python -m cli.benchmark
python -m cli.benchmark --markdown
python -m cli.benchmark --json
```

## Built-In Benchmark Results

Measured with `python -m cli.benchmark --markdown` (`skip_ai_summary=True`, no external network calls):

### Sample Targets
| Sample | Mode | Score | Grade | Findings | Crit/High/Med/Low/Info | Elapsed (ms) |
| --- | --- | ---: | :---: | ---: | --- | ---: |
| `vulnerable_app` | `code` | 16 | F | 33 | 13/12/7/1/0 | 2233.5 |
| `vulnerable_site` | `website` | 39 | F | 21 | 2/4/6/8/1 | 390.1 |
| `clean_app` | `code` | 100 | A | 0 | 0/0/0/0/0 | 1931.6 |

### Precision & Recall by Category
| Category | TP | FP | FN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| AI/LLM Security | 1 | 0 | 0 | 100.00% | 100.00% |
| API Security | 2 | 0 | 0 | 100.00% | 100.00% |
| Attack Surface | 1 | 0 | 0 | 100.00% | 100.00% |
| Authentication | 4 | 0 | 0 | 100.00% | 100.00% |
| CORS | 1 | 0 | 0 | 100.00% | 100.00% |
| Client-Side JS | 1 | 0 | 0 | 100.00% | 100.00% |
| Code Security | 12 | 0 | 0 | 100.00% | 100.00% |
| Cookies & Sessions | 2 | 0 | 0 | 100.00% | 100.00% |
| Information Disclosure | 4 | 0 | 0 | 100.00% | 100.00% |
| Infrastructure | 3 | 0 | 0 | 100.00% | 100.00% |
| Privacy & GDPR | 1 | 0 | 0 | 100.00% | 100.00% |
| Privacy & Logging | 1 | 0 | 0 | 100.00% | 100.00% |
| Secrets | 7 | 0 | 0 | 100.00% | 100.00% |
| Security Headers | 4 | 0 | 0 | 100.00% | 100.00% |
| Supply Chain | 8 | 0 | 0 | 100.00% | 100.00% |
| Transport Security | 2 | 0 | 0 | 100.00% | 100.00% |
| **Overall** | **54** | **0** | **0** | **100.00%** | **100.00%** |

> Note: Built-in sample results reflect known fixture rules (`54` intentional vulnerabilities across `vulnerable_app` and `vulnerable_site`, and `0` issues in `clean_app`). For broader external precision/recall validation, run the CLI scanner against local intentionally vulnerable applications below.

## Running Against External Vulnerable Labs (Local Only)

By default, SSRF protection blocks `localhost` / private IP addresses unless testing a local lab explicitly permitted by `ALLOW_LOCAL_SAMPLE_TARGETS=true` (or running code-mode scans against cloned repositories). Never run external scans without explicit authorization.

### 1. OWASP Juice Shop
```bash
# Source scan (no special network config needed)
git clone --depth 1 https://github.com/juice-shop/juice-shop.git /tmp/juice-shop
python -m cli.runner --mode code --path /tmp/juice-shop --output juice-shop-code.json

# Local live HTTP + code scan
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop
ALLOW_LOCAL_SAMPLE_TARGETS=true python -m cli.runner --mode website --url http://127.0.0.1:3000 --consent
```

### 2. Damn Vulnerable Web Application (DVWA)
```bash
docker run -d --name dvwa -p 8081:80 vulnerables/web-dvwa
ALLOW_LOCAL_SAMPLE_TARGETS=true python -m cli.runner --mode website --url http://127.0.0.1:8081 --consent
```

### 3. OWASP NodeGoat
```bash
git clone --depth 1 https://github.com/OWASP/NodeGoat.git /tmp/NodeGoat
python -m cli.runner --mode code --path /tmp/NodeGoat --output nodegoat-code.json
```
