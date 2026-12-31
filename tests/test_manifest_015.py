"""Offline production urllib transport tests; no live network."""
import copy
import email.message
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from updater import (REPO,LATEST_URL,TAG_URL,GITHUB,MANIFEST_NAME,API_URL,MAX_META,
                     GitHubTransport, UpdateError, Updater, _ManifestRedirect, parse_manifest)

from app import APP_VERSION

TAG="v"+APP_VERSION.rsplit(".",1)[0]+"."+str(int(APP_VERSION.rsplit(".",1)[1])+1)
URL=GITHUB+TAG+"/"+MANIFEST_NAME
CDN="https://release-assets.githubusercontent.com/github-production-release-asset/1?signature=synthetic"

def document(tag=TAG):
    assets=[]
    for suffix in ("","-Portable"):
        name=f"SmartRoute-{tag[1:]}{suffix}-Windows.zip"
        assets.append({"name":name,"state":"uploaded","size":100,"digest":"sha256:"+"a"*64,"browser_download_url":GITHUB+tag+"/"+name})
    return {"schema":1,"repo":REPO,"tag_name":tag,"draft":False,"prerelease":False,"assets":assets}
def headers(**values):
    h=email.message.Message()
    for k,v in values.items():h[k]=v
    return h
def error(url,status,body=b"",**values):
    return urllib.error.HTTPError(url,status,"fixture",headers(**values),io.BytesIO(body))
class Response(io.BytesIO):
    def __init__(self,url,body,**values):
        super().__init__(body);self.url=url;self.headers=headers(**values)
    def geturl(self):return self.url

class Network:
    def __init__(self,*responses):
        self.responses=list(responses);self.calls=[]
    def factory(self,*handlers):self.handlers=handlers;return self
    def open(self,req,timeout):
        self.calls.append((req.full_url,dict(req.header_items()),self.handlers))
        response=self.responses.pop(0)
        if isinstance(response,BaseException):raise response
        return response

class ManifestTests(unittest.TestCase):
    def latest(self,location=TAG_URL+TAG):
        return error(LATEST_URL,302,Location=location)
    def run_transport(self,network,transport=None):
        with patch("urllib.request.build_opener",network.factory):
            return (transport or GitHubTransport()).metadata()
    def test_primary_manifest_no_rest_or_proxy(self):
        for location in (TAG_URL+TAG,"/"+REPO+"/releases/tag/"+TAG):
            n=Network(self.latest(location),Response(CDN,json.dumps(document()).encode()))
            self.assertEqual(self.run_transport(n),document())
            self.assertEqual([x[0] for x in n.calls],[LATEST_URL,URL])
            self.assertTrue(all(not any(k.lower() in ("authorization","cookie","proxy-authorization") for k in h) for _,h,_ in n.calls))
    def test_redirect_strict(self):
        for value in ("https://evil.example/","//github.com/"+REPO+"/releases/tag/"+TAG,TAG_URL+TAG+"?extra=1",
                      "https://github.com.evil.example/"+REPO+"/releases/tag/"+TAG, "http://github.com/"+REPO+"/releases/tag/"+TAG):
            n=Network(self.latest(value))
            with self.assertRaises(UpdateError):self.run_transport(n)
            self.assertEqual(len(n.calls),1)
        handler=_ManifestRedirect(URL)
        req=urllib.request.Request(URL)
        for loc in ("https://gh-proxy.com/"+URL,"http://release-assets.githubusercontent.com/asset","https://github.com/Other/Repo/releases/download/v1.0.0/file.json","https://user@release-assets.githubusercontent.com/asset"):
            with self.assertRaises(UpdateError):
                handler.redirect_request(req,None,302,"",headers(),loc)
        self.assertEqual(handler.redirect_request(req,None,302,"",headers(),CDN).full_url,CDN)
    def test_invalid_manifest_no_downgrade(self):
        for broken in ({"schema":True},{"repo":"Other/Repo"},{"tag_name":"v9.9.9"},{"draft":True},{"assets":[]}, {"schema":2}):
            doc=document();doc.update(broken)
            n=Network(self.latest(),Response(CDN,json.dumps(doc).encode()))
            with self.assertRaises(UpdateError):self.run_transport(n)
            self.assertEqual(len(n.calls),2)
        doc=document();doc["assets"][1]["digest"]="sha256:bad"
        with self.assertRaises(UpdateError):parse_manifest(doc,TAG)
        n=Network(self.latest(),Response(CDN,b"x"*(MAX_META+1)))
        with self.assertRaises(UpdateError) as ctx:self.run_transport(n)
        self.assertEqual(ctx.exception.code,"metadata_size")
        n=Network(self.latest(),Response("https://gh-proxy.org/"+URL,b"{}"))
        with self.assertRaises(UpdateError) as ctx:self.run_transport(n)
        self.assertEqual(ctx.exception.code,"unsafe_redirect")
    def test_legacy_or_transient_manifest_rest_fallback(self):
        for status in (404,503):
            n=Network(self.latest(),error(URL,status),Response(API_URL,json.dumps(document()).encode()))
            self.assertEqual(self.run_transport(n),document())
            self.assertEqual([x[0] for x in n.calls],[LATEST_URL,URL,API_URL])
        n=Network(self.latest(),error(URL,404),Response(API_URL,json.dumps(document("v9.9.9")).encode()))
        with self.assertRaises(UpdateError):self.run_transport(n)
    def test_quota_backoff_and_static_bypass(self):
        clock=[1000];t=GitHubTransport(lambda:clock[0])
        n=Network(self.latest(),error(URL,404),error(API_URL,403,**{"X-RateLimit-Remaining":"0","X-RateLimit-Reset":"1600"}))
        with self.assertRaises(UpdateError) as ctx:self.run_transport(n,t)
        self.assertEqual(ctx.exception.code,"api_rate_limit")
        self.assertEqual(t.api_retry_until,1600)
        n=Network(self.latest(),error(URL,404))
        with self.assertRaises(UpdateError) as ctx:self.run_transport(n,t)
        self.assertEqual(ctx.exception.code,"api_rate_limit");self.assertEqual(len(n.calls),2)
        n=Network(self.latest(),Response(CDN,json.dumps(document()).encode()))
        self.assertEqual(self.run_transport(n,t),document())
        clock[0]=1601
        n=Network(self.latest(),error(URL,404),Response(API_URL,json.dumps(document()).encode()))
        self.assertEqual(self.run_transport(n,t),document())
    def test_nonquota_denied_and_bounded_retry(self):
        t=GitHubTransport(lambda:1000)
        n=Network(self.latest(),error(URL,404),error(API_URL,403,b'{"message":"Forbidden"}'))
        with self.assertRaises(UpdateError) as ctx:self.run_transport(n,t)
        self.assertEqual(ctx.exception.code,"api_denied")
        self.assertEqual(t.api_retry_until,1300)
        t=GitHubTransport(lambda:1000)
        n=Network(self.latest(),error(URL,404),error(API_URL,429,**{"Retry-After":"9999999"}))
        with self.assertRaises(UpdateError) as ctx:self.run_transport(n,t)
        self.assertEqual(ctx.exception.code,"api_rate_limit");self.assertEqual(t.api_retry_until,22600)
    def test_persist_api_backoff(self):
        clock=lambda:1000
        with tempfile.TemporaryDirectory() as d:
            u=Updater(d,clock=clock)
            n=Network(self.latest(),error(URL,404),error(API_URL,429,**{"Retry-After":"120"}))
            with patch("urllib.request.build_opener",n.factory),self.assertRaises(UpdateError):u.check()
            other=Updater(d,clock=clock)
            self.assertEqual(other.transport.api_retry_until,1120)
            n=Network(self.latest(),error(URL,404))
            with patch("urllib.request.build_opener",n.factory),self.assertRaises(UpdateError):other.check()
            self.assertEqual(len(n.calls),2)

if __name__=="__main__":unittest.main()
