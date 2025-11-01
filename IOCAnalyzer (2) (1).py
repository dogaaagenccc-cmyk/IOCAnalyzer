import requests
import json

class IOCAnalyzer:
        
    def query_platform(self, platform, api_key):
        if platform.lower() == "virustotal":
            return self.query_virustotal(api_key)
        elif platform.lower() == "urlscan":
            return self.query_urlscan(api_key)
        elif platform.lower() == "abuseipdb":
            return self.query_abuseipdb(api_key)
        else:
            raise ValueError("Unsupported platform")
    
    def query_virustotal(self, api_key):

        url = "https://www.virustotal.com/vtapi/v2/file/report"

        params = {"apikey": api_key, "resource": "BD94760347BABBB0B12ADFEB41FF01B90DD7F4C16F9B6C2088CD2526F6223898"}

        response = requests.request(method='POST', url=url, data=params)
    
        return response.json()
    
    def query_urlscan(self, api_key):
        url = 'https://urlscan.io/api/v1/scan/'
        headers = {'API-Key': api_key ,'Content-Type':'application/json'}
        data = {"url": "https://adeo.com.tr/public/kariyer/", "visibility": "public"}

        response = requests.request(method='POST', url=url, headers=headers, data=json.dumps(data))
        return response.json()
    
    def query_abuseipdb(self, api_key):
        url = 'https://api.abuseipdb.com/api/v2/check'

        querystring = {'ipAddress': '176.237.203.37', 'maxAgeInDays': '90'}
        headers = {'Accept': 'application/json', 'Key': api_key}

        response = requests.request(method='GET', url=url, headers=headers, params=querystring)
        return response.json()


# Örnek kullanım
ioc_analyzer = IOCAnalyzer()

# Örnek Virustotal sorgusu
vt_response = ioc_analyzer.query_platform("Virustotal","c2ff3f02f76410bb99cbe90de0b619c240d85b913ead2033bb5667a84481dd2f")
print("VirusTotal Response:")
print(vt_response)

# Örnek URLScan sorgusu
urlscan_response = ioc_analyzer.query_platform("URLScan", "66846ab2-1966-41f2-80f7-45e1b29299f4")
print("\nURLScan Response:")
print(urlscan_response)

# Örnek AbuseIPDB sorgusu
abuseipdb_response = ioc_analyzer.query_platform("AbuseIPDB", "b0a397d55579d53288a3825b6ff12f2f3c60294b0b44bfa5a7164ce851cc0b01e90de36bcd5d1da7")
print("\nAbuseIPDB Response:")
print(abuseipdb_response)