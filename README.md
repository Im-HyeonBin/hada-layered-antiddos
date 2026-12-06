# HADA: tools for validating a layered Anti-DDoS design

Tools used to check for false positives when a Snort IPS is placed inline behind a commercial
Anti-DDoS appliance (HADA, Hierarchical Anti-DDoS Architecture).

Paper: *HADA: A Hierarchical Anti-DDoS Architecture for Mitigating L7 Detection Gaps*, Journal of
the Korea Institute of Information and Communication Engineering (JKIICE) 30(7), 2026.
[DOI: 10.6109/jkiice.2026.30.7.1262](https://doi.org/10.6109/jkiice.2026.30.7.1262)

## What is in this repository

| Included | Not included |
|---|---|
| A generator of normal user web traffic | Attack generation scripts |
| A test web server to run that traffic against | The inline Snort rule files |
| | Measurement data (see the paper) |

- **Attack scripts.** The study reproduced four L7 attacks (RUDY, Slow Read, Invalid Method and
  Abnormal Status). They work against any target as written, so they are not published.
- **Snort rules.** The multi-stage detection logic (TCP stream reassembly, HTTP normalization and
  Flowbits-based state tracking) is described as Algorithm 1 in the paper. The rule files themselves
  are not part of this repository.
- **Measurements.** Peak CPU usage, peak active connections, miss rate, RTT and throughput are
  reported in the paper.

## Layout

```
normal_traffic/
  natural_legitimate_traffic.py   generator of user-like traffic: follows links, fetches assets,
                                  revalidates caches, uses random think times, and can issue searches,
                                  POSTs, uploads and API calls
  test_web_server.py              Flask test server with search, POST, upload, API, blog and static pages
```

The generator is meant for checking that a defense does not block ordinary requests (false-positive
validation). Its defaults are conservative, and state-changing paths (POST, upload) are off unless
you enable them.

## Usage

```bash
pip install flask requests

# Test target (port 80 needs root; change the port in the last lines to avoid that)
python3 normal_traffic/test_web_server.py

# Normal traffic against it
python3 normal_traffic/natural_legitimate_traffic.py http://127.0.0.1 --duration 300 --users 2
```

Run it only in an environment you are authorized to test. Run `--help` for the options
(`--enable-posts`, `--enable-upload`, `--enable-api`, `--seed`, and others).

## Scope of the results

The paper's results were obtained under the default policy of one commercial appliance. They are not a
statement about commercial appliances in general. The experiments used plaintext HTTP; TLS is discussed
only as an extension.

## License

MIT. See [LICENSE](LICENSE).
