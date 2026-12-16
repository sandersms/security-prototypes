import json
from urllib.request import Request, urlopen

url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
request = Request(url, headers={"User-Agent": "Python KEV catalog fetcher"})

with urlopen(request, timeout=30) as response:
    catalog = json.load(response)

with open("known_exploited_vulnerabilities.json", "w", encoding="utf-8") as file:
    json.dump(catalog, file, indent=2)

print(f"Downloaded {catalog['count']} vulnerabilities")
