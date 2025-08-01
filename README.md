# DNS and HTTP enumerator written in Python and Go

---

## How to use
- For python quick execution
```bash
python script.py --url <url> --output < output filename >
```
- For Go quick execution
```bash
go run main.go --url <url> --output < out filename >
```

### Differences
The python script runs a more detailed analysis on the certs and returns the list of all subdomains if they are reachable or not. The go script only returns reachable ones. 