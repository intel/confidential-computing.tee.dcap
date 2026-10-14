#
# Copyright(c) 2020-2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause
#

import urllib3
import requests
import json
import binascii
import re
from os import environ
from urllib import parse, request

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
# Prefer pycryptography for cert verification if new
# enough, but fallback to pyopenssl
try:
    # 'verification' module available from >= 42.0.0, but
    # the required 'ExtensionPolicy' API is from >= 45.0.0
    from cryptography.x509 import verification
    if not hasattr(verification, 'ExtensionPolicy'):
        verification = None
    else:
        crypto = None
except ImportError:
    verification = None

if verification is None:
    try:
        from OpenSSL import crypto
    except ModuleNotFoundError:
        # Fallback to spawning 'openssl' binary if
        # pyopenssl is not available
        crypto = None
        import tempfile
        # Safe fallback: arguments are passed directly without invoking a shell.
        import subprocess  # nosec B404

from platform import system
if system() == 'Windows':
    from pypac import PACSession
from lib.intelsgx.credential import Credentials
from requests.adapters import HTTPAdapter
from urllib3.util import Retry
from packaging.version import Version
from collections import OrderedDict

certBegin= '-----BEGIN CERTIFICATE-----'
certEnd= '-----END CERTIFICATE-----'
certEndOffset= len(certEnd)

# SSRF allow-list for CRL/collateral fetches. The URL is extracted from a
# server-supplied certificate and is therefore attacker-influenceable, so
# getFileFromUrl() only fetches from hosts on this list. The baseline covers the
# official external Intel PCS origin and its subdomains. Each entry matches the
# host exactly or as a parent domain (".<entry>" suffix).
_TRUSTED_PCS_HOSTS = (
    'trustedservices.intel.com',
)

# Name of the environment variable used to extend (never replace) the trusted
# host allow-list. Value is a comma-separated list of bare hostnames, e.g.
# "pccs.example.com,api.internal.corp". Use it to opt in to additional trusted
# origins (such as internal PCCS/CDN hosts) without editing code; the baseline
# hosts in _TRUSTED_PCS_HOSTS always remain trusted.
_EXTRA_TRUSTED_PCS_HOSTS_ENV = 'PCSCLIENT_EXTRA_TRUSTED_HOSTS'

# A bare DNS hostname: dot-separated labels of letters/digits/hyphens, each
# label 1-63 chars and not starting or ending with a hyphen, total <= 253 chars.
# Tokens that look like URLs, host:port pairs, paths or userinfo (i.e. contain
# '://', '/', '@', ':' or whitespace) do not match and are ignored by the parser
# below so they cannot silently distort or broaden the allow-list.
_HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)'
    r'(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$')

def _trusted_pcs_hosts():
    # Baseline plus any additive hosts from the environment. Entries are
    # normalised to lowercase and stripped; empty tokens and malformed entries
    # (anything that is not a bare hostname) are ignored.
    hosts = list(_TRUSTED_PCS_HOSTS)
    for token in environ.get(_EXTRA_TRUSTED_PCS_HOSTS_ENV, '').split(','):
        host = token.strip().lower()
        if host and _HOSTNAME_RE.match(host):
            hosts.append(host)
    return tuple(hosts)

def CN(name):
    return name.get_attributes_for_oid(x509.NameOID.COMON_NAME)[0].value

class PCS:
    BaseUrl= ''
    ApiVersion= 3
    Key= ''
    HttpError= 200
    Errors= []
    Verbose= True

    # HTTP header name
    HDR_TCB_INFO_ISSUER_CHAIN = 'SGX-TCB-Info-Issuer-Chain'
    HDR_PCK_Certificate_Issuer_Chain = 'SGX-PCK-Certificate-Issuer-Chain'
    HDR_Enclave_Identity_Issuer_Chain = 'SGX-Enclave-Identity-Issuer-Chain'
    HDR_FMSPC = 'SGX-FMSPC'

    def __init__(self, url, apiVersion,key):
        self.BaseUrl = url
        self.ApiVersion = apiVersion
        self.Key= key
        if apiVersion >= 4:
            PCS.HDR_TCB_INFO_ISSUER_CHAIN = 'TCB-Info-Issuer-Chain'

    def api_version(self):
        return self.ApiVersion

    def _geturl(self, func, type='sgx'):
        if type == 'sgx':
            return parse.urljoin(self.BaseUrl, func)
        elif type == 'tdx':
            return parse.urljoin(self.BaseUrl.replace('/sgx/', '/tdx/'), func)
        else:
            raise Exception('Internal error!')

    def _get_request(self, url, needKey):
        if self.Verbose:
            print(url)

        headers = {}
        if needKey :
            headers['Ocp-Apim-Subscription-Key'] = self.Key
        
        PARAMS = {}
        https = requests.Session()
        if Version(urllib3.__version__) < Version('1.26.0'):
            https.mount("https://", HTTPAdapter(max_retries=Retry(method_whitelist=["HEAD", "GET", "PUT", "POST", "DELETE", "OPTIONS", "TRACE"])))
        else:
            https.mount("https://", HTTPAdapter(max_retries=Retry(allowed_methods=["HEAD", "GET", "PUT", "POST", "DELETE", "OPTIONS", "TRACE"])))
        r = https.get(url = url, headers=headers, params = PARAMS, verify=True)

        return r

    def _post_request(self, url, data, needKey):
        if self.Verbose:
            print(url)

        headers = {'Content-type': 'application/json', 'Accept': 'text/plain'}
        if needKey :
            headers['Ocp-Apim-Subscription-Key'] = self.Key
        
        PARAMS = {}
        https = requests.Session()
        if Version(urllib3.__version__) < Version('1.26.0'):
            https.mount("https://", HTTPAdapter(max_retries=Retry(method_whitelist=["HEAD", "GET", "PUT", "POST", "DELETE", "OPTIONS", "TRACE"])))
        else:
            https.mount("https://", HTTPAdapter(max_retries=Retry(allowed_methods=["HEAD", "GET", "PUT", "POST", "DELETE", "OPTIONS", "TRACE"])))
        r = https.post(url = url, headers=headers, params = PARAMS, data=json.dumps(data), verify=True)

        return r

#----------------------------------------------------------------------------
# Certificate verification
#----------------------------------------------------------------------------

    def init_cert_store(self, pychain):
        store= crypto.X509Store()
        
        for tcert in pychain:
            store.add_cert(crypto.X509.from_cryptography(tcert))

        return store

    def verify_crl_trust(self, pychain_in, pycrl):
        # Copy our list so we don't modify the original
        pychain= pychain_in[:]

        # The chain_pem is our CRL issuer and the CA for the issuer.
        # Verify that first.

        pycert= pychain.pop()
        if not self.verify_cert_trust(pychain, [pycert]):
            self.error("Could not verify CRL signing certificate")
            return False

        # Now verify the CRL signature

        signer_key= pycert.public_key()

        if not pycrl.is_signature_valid(signer_key):
            self.error("Could not verify CRL signature")
            return False

        # Check the crl issuer

        if pycrl.issuer != pycert.subject:
            self.error("CRL issuer doesn't match issuer chain")
            return False

        return True

    def verify_cert_trust(self, pychain, pycerts):
        if verification is not None:
            store= verification.Store(pychain)

            builder= verification.PolicyBuilder().store(store)
            builder= builder.extension_policies(
                ee_policy=verification.ExtensionPolicy.permit_all(),
                ca_policy=verification.ExtensionPolicy.webpki_defaults_ca())

            verifier= builder.build_client_verifier()
            for pycert in pycerts:
                try:
                    verifier.verify(pycert,[])
                except verification.VerificationError as e:
                    # Printing or logging the error details
                    print(e)
                    return False
        elif crypto is not None:
            store= self.init_cert_store(pychain)

            for pycert in pycerts:
                store_ctx= crypto.X509StoreContext(
                    store, crypto.X509.from_cryptography(pycert))
                try:
                    store_ctx.verify_certificate()
                except crypto.X509StoreContextError as e:
                    # Printing or logging the error details
                    print(e)
                    return False
        else:
            with tempfile.NamedTemporaryFile("wb") as chainfile:
                for cert in pychain:
                    chainfile.write(cert.public_bytes(serialization.Encoding.PEM))
                chainfile.flush()

                for cert in pycerts:
                    with tempfile.NamedTemporaryFile("wb") as certfile:
                        certfile.write(cert.public_bytes(serialization.Encoding.PEM))
                        certfile.flush()

                        try:
                            subprocess.check_call(["openssl", "verify",
                                                   "-CAfile", chainfile.name, certfile.name],
                                                  stdout=subprocess.DEVNULL)
                        except subprocess.CalledProcessError as e:
                            return False

        return True

    def verify_signature(self, pycert, signature, msg):
        # OpenSSL expects the signature to be ASN1-encoded.

        # r and s must be positive ints, so if the high bit is set in 
        # the first byte, prepend 0x00 to indicate an unsigned value.

        r= signature[0:32]
        r= r.lstrip(b'\x00')
        if r[0] & 0x80:
            r= bytes([0])+r

        s= signature[32:]
        s= s.lstrip(b'\x00')
        if s[0] & 0x80:
            s= bytes([0])+s

        # ASN1 encode as a sequnce of two integers:
        # 0x30 || len(following) || 0x02 || len(r) || r || 0x02 || len(s) || s

        sig= bytes([0x30,len(r)+len(s)+4,2,len(r)]) + r + bytes([2,len(s)]) + s

        try:
            pycert.public_key().verify(
                sig, msg, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as e:
            self.error('Signature verification failed: {:s}'.format(str(e)))
            return False

        return True

    def pem_to_pycert(self, cert_pem):
        return x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))

    def pems_to_pycerts(self, certs_pem):
        pycerts= []
        for cert_pem in certs_pem:
            pycerts.append(self.pem_to_pycert(cert_pem))
        return pycerts

    def parse_chain_pem(self, chain_pem):
        certs_pem= []
        l= len(chain_pem)
        spos= chain_pem.find(certBegin)
        while spos > -1:
            epos= chain_pem.find(certEnd, spos)
            if epos == -1:
                return None
            epos+= certEndOffset+1
            certs_pem.append( chain_pem[spos:epos] )
            if epos >= l:
                break
            spos= chain_pem.find(certBegin, epos)

        return certs_pem

    # Sort certificate chain
    #----------------------------------------

    def sort_pycert_chain(self, chain_in):
        lchain= len(chain_in)

        # Special cases

        if lchain == 0 or lchain == 1:
            return chain_in
        elif lchain == 2:
            cert0= chain_in[0]
            cert1= chain_in[1]

            if cert0.subject == cert1.issuer:
                return chain_in
            elif cert1.subject == cert0.issuer:
                chain_in.reverse()
                return chain_in
            else:
                self.error('multiple certs with no issuer in chain')
                return None

        # First, are they already sorted?

        sorted= True
        for i in range(1, len(chain_in)):
            cert= chain_in[i]
            pcert= chain_in[i-1]
            if cert.issuer != pcert.subject:
                sorted= False
                break

        if sorted:
            return chain_in

        chain= chain_in[:]
        sorted_chain= []

        # Look for any self-signed certs. There should be 0 or 1.

        cert_subjects= {}
        rootidx= -1
        for i in range(0, len(chain)):
            cert= chain[i]
            subject= cert.subject
            issuer= cert.issuer
            cert_subjects[CN(subject)]= cert
            print("cert: {:s} <- {:s}" . format(CN(subject), CN(issuer)))

            if subject == issuer:
                if len(sorted_chain) > 0:
                    self.error('multiple root certificates in chain')
                    return None

                sorted_chain.append(cert)
                rootidx= i

        if rootidx > -1:
            chain.pop(rootidx)

        # Map issuers to subjects

        issued_by= {}
        issuer_to= {}

        for cert in chain:
            issuer= CN(cert.issuer)
            subject= CN(cert.subject)

            if issuer in issued_by:
                self.error('multiple certs issued by same cert in chain')
                return None

            if issuer in issuer_to:
                self.error('multiple certs issued by same cert in chain')
                return None

            issued_by[issuer]= subject
            issuer_to[subject]= issuer

        # Find the top of the chain (if necessary)

        if len(sorted_chain) > 0:
            for cert in chain:
                issuer= CN(cert.issuer)
                if issuer not in issued_by:
                    if len(sorted_chain) > 0:
                        self.error('multiple certs with no issuer')
                        return None
                    sorted_chain.append(cert)

        if not len(sorted_chain):
            self.error('circular issuer chain')
            return None

        # Build the sorted chain

        cert= sorted_chain[0]

        while len(sorted_chain) < lchain:
            issuer_subject= CN(cert.subject)

            if issuer_subject not in issuer_to:
                self.error('cert in chain with no issuer')
                return None

            child_subject= issuer_to[issuer_subject]
            ncert= cert_subjects[child_subject]
            cert= ncert

        return sorted_chain

#----------------------------------------------------------------------------
# Error messages
#----------------------------------------------------------------------------

    def clear_errors(self):
        self.Errors= []

    def error(self, msg):
        self.Errors.append(msg)

    def perror(self, prefix):
        for msg in self.Errors:
            print("{:s}: {:s}".format(prefix, msg))

    def strerror(self):
        return "\n".join(self.Errors)

#----------------------------------------------------------------------------
# PCS: Get PCK Certificate(s)
#----------------------------------------------------------------------------

    def get_pck_cert(self, eppid, pceid, cpusvn, pcesvn, dec=None):
        self.clear_errors()
        url= self._geturl('pckcert')
        url+= "?encrypted_ppid={:s}&pceid={:s}&cpusvn={:s}&pcesvn={:s}".format(
            eppid, pceid, cpusvn, pcesvn)

        response= self._get_request(url, True)
        if response.status_code != 200:
            print(str(response.content, 'utf-8'))
            if response.status_code == 401:
                try:
                    Credentials().set_pcs_api_key('')   #reset ApiKey
                except:
                    # If keyring is unavailable, we don't want to trigger
                    # traceback, as the user may have declined to save
                    # the key in the keyring earlier
                    pass
            return None

        # Verify expected headers

        if 'Request-ID' not in response.headers:
            self.error("Response missing Request-ID header")
            return None
        if PCS.HDR_PCK_Certificate_Issuer_Chain not in response.headers:
            self.error("Response missing SGX-PCK-Certificate-Issuer-Chain header")
            return None

        if 'Content-Type' not in response.headers or response.headers['Content-Type'] != 'application/x-pem-file':
            self.error("Content-Type should be application/x-pem-file")
            return None

        # Validate certificate with signer

        chain= parse.unquote(
            response.headers[PCS.HDR_PCK_Certificate_Issuer_Chain]
        )

        chain_pems= self.parse_chain_pem(chain)
        pychain= self.pems_to_pycerts(chain_pems)
        pychain= self.sort_pycert_chain(pychain)
        if pychain is None:
            return None

        cert_pem= response.content
        pycert= self.pem_to_pycert(cert_pem)

        if not self.verify_cert_trust(pychain, [pycert]):
            self.error("Could not validate certificate using trust chain")
            return None

        if dec is not None:
            cert_pem = str(cert_pem, dec)

        return [cert_pem, response.getheader(PCS.HDR_PCK_Certificate_Issuer_Chain)]

    def get_cpusvn_from_tcb(self, tcb):
        return ("%0.2X" % tcb['sgxtcbcomp01svn'] + 
            "%0.2X" % tcb['sgxtcbcomp02svn'] + 
            "%0.2X" % tcb['sgxtcbcomp03svn'] + 
            "%0.2X" % tcb['sgxtcbcomp04svn'] + 
            "%0.2X" % tcb['sgxtcbcomp05svn'] + 
            "%0.2X" % tcb['sgxtcbcomp06svn'] + 
            "%0.2X" % tcb['sgxtcbcomp07svn'] + 
            "%0.2X" % tcb['sgxtcbcomp08svn'] + 
            "%0.2X" % tcb['sgxtcbcomp09svn'] + 
            "%0.2X" % tcb['sgxtcbcomp10svn'] + 
            "%0.2X" % tcb['sgxtcbcomp11svn'] + 
            "%0.2X" % tcb['sgxtcbcomp12svn'] + 
            "%0.2X" % tcb['sgxtcbcomp13svn'] + 
            "%0.2X" % tcb['sgxtcbcomp14svn'] + 
            "%0.2X" % tcb['sgxtcbcomp15svn'] + 
            "%0.2X" % tcb['sgxtcbcomp16svn'])

    def get_pck_certs(self, eppid, pceid, platform_manifest, dec=None):
        self.clear_errors()
        certs_pem= []
        url= self._geturl('pckcerts')

        if self.ApiVersion >= 3 and platform_manifest :
            data = {}
            data["pceid"] = pceid
            data["platformManifest"] = platform_manifest
            response= self._post_request(url, data, True)
        else:
            url+= "?encrypted_ppid={:s}&pceid={:s}".format(eppid, pceid)
            response= self._get_request(url, True)

        if response.status_code != 200:
            print(str(response.content, 'utf-8'))
            if response.status_code == 401:
                try:
                    Credentials().set_pcs_api_key('')   #reset ApiKey
                except:
                    # If keyring is unavailable, we don't want to trigger
                    # traceback, as the user may have declined to save
                    # the key in the keyring earlier
                    pass
            return None

        # Verify expected headers
        if 'Request-ID' not in response.headers:
            self.error("Response missing Request-ID header")
            return None
        if PCS.HDR_PCK_Certificate_Issuer_Chain not in response.headers:
            self.error("Response missing SGX-PCK-Certificate-Issuer-Chain header")
            return None

        if 'Content-Type' not in response.headers or response.headers['Content-Type'] != 'application/json':
            self.error("Content-Type should be application/json")
            return None
    
        # Validate the certificates with signer
        chain= parse.unquote(
            response.headers[PCS.HDR_PCK_Certificate_Issuer_Chain]
        )
        chain_pems= self.parse_chain_pem(chain)
        pychain= self.pems_to_pycerts(chain_pems)
        pychain= self.sort_pycert_chain(pychain)
        if pychain is None:
            return None

        certs_available = []
        certs_not_available = []
        data= response.content
        tcbcerts = json.loads(data)
        tcbcerts_na = list(filter(lambda x: x["cert"] == 'Not available', tcbcerts))
        tcbcerts_valid = list(filter(lambda x: x["cert"] != 'Not available', tcbcerts))
        for tcbcert in tcbcerts_na:
            certs_not_available.append({
                "enc_ppid":eppid,
                "platform_manifest":platform_manifest,
                "qe_id":"",
                "pce_id":pceid,
                "cpu_svn":self.get_cpusvn_from_tcb(tcbcert['tcb']),
                "pce_svn":str(tcbcert['tcb']['pcesvn'])
            })

        for tcbcert in tcbcerts_valid:
            certs_available.append(tcbcert)
            cert_pem= parse.unquote(tcbcert['cert'])
            certs_pem.append(cert_pem)

        pycerts= self.pems_to_pycerts(certs_pem)
        if not self.verify_cert_trust(pychain, pycerts):
            self.error("Could not validate certificate using trust chain")
            return None

        return [certs_available, certs_not_available, response.headers[PCS.HDR_PCK_Certificate_Issuer_Chain], response.headers[PCS.HDR_FMSPC]]


#----------------------------------------------------------------------------
# PCS: Get Revocation List
#----------------------------------------------------------------------------

    def get_pck_crl(self, target, dec=None):
        self.clear_errors()
        if ( target != 'processor' and target != 'platform' ):
            self.error('Invalid argument')
            return None

        url= self._geturl('pckcrl')
        if self.ApiVersion<3:
            url+= "?ca={:s}".format(target)
        else:
            url+= "?ca={:s}&encoding=der".format(target)

        response= self._get_request(url, False)
        if response.status_code != 200:
            self.error(response.status_code)
            return None

        # Verify expected headers
        if 'Request-ID' not in response.headers:
            self.error("Response missing Request-ID header")
            return None
        if 'SGX-PCK-CRL-Issuer-Chain' not in response.headers:
            self.error("Response missing SGX-PCK-CRL-Issuer-Chain header")
            return None

        # Validate the CRL 

        chain= parse.unquote(
            response.headers['SGX-PCK-CRL-Issuer-Chain']
        )
        chain_pems= self.parse_chain_pem(chain)
        pychain= self.pems_to_pycerts(chain_pems)
        pychain= self.sort_pycert_chain(pychain)
        if pychain is None:
            return None

        crl= response.content
        if self.ApiVersion<3:
            crl_str= str(crl, dec)
            pycrl= x509.load_pem_x509_crl(crl)
        else:
            crl_str= binascii.hexlify(crl).decode(dec)
            pycrl= x509.load_der_x509_crl(crl)

        if not self.verify_crl_trust(pychain, pycrl):
            self.error("Could not validate certificate using trust chain")
            return None

        return [crl_str, response.headers['SGX-PCK-CRL-Issuer-Chain']]

#----------------------------------------------------------------------------
# PCS: Get FMSPC List
#----------------------------------------------------------------------------

    def get_fmspcs(self, platform, dec=None):
        self.clear_errors()
        if ( platform not in ['all', 'client', 'E3', 'E5'] ):
            self.error('Invalid argument')
            return None

        url= self._geturl('fmspcs')
        if self.ApiVersion<4:
            self.error('API /fmspcs not supported')
            return None
        else:
            url+= "?platform={:s}".format(platform)

        response= self._get_request(url, False)
        if response.status_code != 200:
            self.error(response.status_code)
            return None

        # Verify expected headers
        if 'Request-ID' not in response.headers:
            self.error("Response missing Request-ID header")
            return None

        return response.json()

#----------------------------------------------------------------------------
# PCS: Get TCB Info
#----------------------------------------------------------------------------

    def get_tcb_info(self, fmspc, type, update, dec=None):
        self.clear_errors()
        url= self._geturl('tcb', type)
        url+= "?fmspc={:s}&update={:s}".format(fmspc,update)

        response= self._get_request(url, False)
        if response.status_code != 200:
            print(str(response.content, 'utf-8'))
            return None

        # Verify required headers

        if 'Request-ID' not in response.headers:
            self.error("Response missing Request-ID header")
            return None
        if PCS.HDR_TCB_INFO_ISSUER_CHAIN not in response.headers:
            self.error("Response missing TCB_INFO_ISSUER_CHAIN header")
            return None

        if 'Content-Type' not in response.headers or response.headers['Content-Type'] != 'application/json':
            self.error("Content-Type should be application/json")
            return None

        # Extract the certificate chain
        chain= parse.unquote(
            response.headers[PCS.HDR_TCB_INFO_ISSUER_CHAIN]
        )

        chain_pems= self.parse_chain_pem(chain)
        pychain= self.pems_to_pycerts(chain_pems)
        pychain= self.sort_pycert_chain(pychain)
        if pychain is None:
            return None

        # Verify the signing cert
        signcert= pychain.pop()
        if not self.verify_cert_trust(pychain, [signcert]):
            self.error("Could not validate certificate using trust chain")
            return None

        # Verify the ECDSA signature. This is calculated over the JSON
        # string of the tcbInfo parameter, which is itself in the
        # JSON of the output. We need to keep order of fields exactly
        # as it was in original string, so use OrderedDict.

        data= response.content
        datastr= str(data, 'utf-8')

        tcbinfo= json.loads(datastr, object_pairs_hook=OrderedDict)
        if 'tcbInfo' not in tcbinfo:
            self.error("Could not extract tcbInfo from JSON")
            return None

        msg= json.dumps(tcbinfo['tcbInfo'], separators=(',', ':')).encode('utf-8')

        # Now get the signature. Just parse the response as JSON and
        # extract it.

        signature_hex= tcbinfo['signature']
        signature= bytes.fromhex(signature_hex)
        
        # Now verify the signature

        if not self.verify_signature(signcert, signature, msg):
            return None

        if dec is not None:
            data = str(data, dec)
        
        return [data, response.headers[PCS.HDR_TCB_INFO_ISSUER_CHAIN]]

#----------------------------------------------------------------------------
# PCS: Get QE/QVE/TD_QE Identity
#----------------------------------------------------------------------------

    def get_enclave_identity(self, name, update, dec=None):
        self.clear_errors()

        if name == 'tdqe':
            url= self._geturl('qe/identity', 'tdx')
        else:
            url= self._geturl(name + '/identity', 'sgx')
        url+= "?update={:s}".format(update)

        response= self._get_request(url, False)
        if response.status_code != 200:
            print(str(response.content, 'utf-8'))
            return None

        # Verify required headers

        if 'Request-ID' not in response.headers:
            self.error("Response missing Request-ID header")
            return None
        if PCS.HDR_Enclave_Identity_Issuer_Chain not in response.headers:
            self.error("Response missing SGX-Enclave-Identity-Issuer-Chain header")
            return None

        if 'Content-Type' not in response.headers or response.headers['Content-Type'] != 'application/json':
            self.error("Content-Type should be application/json")
            return None

        # Extract the certificate chain

        chain= parse.unquote(
            response.headers[PCS.HDR_Enclave_Identity_Issuer_Chain]
        )
        chain_pems= self.parse_chain_pem(chain)
        pychain= self.pems_to_pycerts(chain_pems)
        pychain= self.sort_pycert_chain(pychain)
        if pychain is None:
            return None

        # Verify the signing cert
        signcert= pychain.pop()
        if not self.verify_cert_trust(pychain, [signcert]):
            self.error("Could not validate certificate using trust chain")
            return None

        # Verify the ECDSA signature. This is calculated over the JSON
        # string of the tcbInfo parameter, which is itself in the
        # JSON of the output. We need to keep order of fields exactly
        # as it was in original string, so use OrderedDict.

        data= response.content
        datastr= str(data, 'utf-8')

        enclave_identity= json.loads(datastr, object_pairs_hook=OrderedDict)
        if 'enclaveIdentity' not in enclave_identity:
            self.error("Could not extract enclaveIdentity from JSON")
            return None

        msg= json.dumps(enclave_identity['enclaveIdentity'], separators=(',', ':')).encode('utf-8')

        # Now get the signature. Just parse the response as JSON and
        # extract it.

        signature_hex= enclave_identity['signature']
        signature= bytes.fromhex(signature_hex)
        
        # Now verify the signature

        if not self.verify_signature(signcert, signature, msg):
            return None

        if dec is not None:
            data = str(data, dec)

        return [data, response.headers[PCS.HDR_Enclave_Identity_Issuer_Chain]]

    @staticmethod
    def _pcs_cdp_url_rejection_reason(url):
        # Return a human-readable reason why url is not an acceptable PCS
        # CRL/collateral source, or None if it is acceptable. The URL is
        # extracted from a server-supplied certificate and is therefore
        # attacker-influenceable, so it is only fetched when it is an https URL
        # whose host is on the trusted allow-list (_trusted_pcs_hosts(): the
        # baseline Intel PCS origin plus any hosts added via the
        # PCSCLIENT_EXTRA_TRUSTED_HOSTS environment variable), or a subdomain of
        # one. urlparse resolves .hostname to the authority after any "user@"
        # userinfo, so the classic
        # "https://trustedservices.intel.com@evil.com/" SSRF bypass already
        # fails the host check; reject userinfo explicitly for defence in depth.
        try:
            parsed = parse.urlparse(url)
        except (ValueError, AttributeError):
            return "the URL could not be parsed"
        if parsed.scheme.lower() != 'https':
            return ("its scheme is '{}', but only 'https' collateral URLs are "
                    "allowed".format(parsed.scheme))
        if parsed.username is not None or parsed.password is not None:
            return "it embeds userinfo (user@host), which is not allowed"
        try:
            port = parsed.port
        except ValueError:
            return "it specifies an invalid port"
        if port is not None and port != 443:
            return ("it specifies port {}, but only the default https port "
                    "(443) is allowed".format(port))
        host = (parsed.hostname or '').lower()
        # Accept the canonical fully-qualified form ("host.") by stripping a
        # single trailing dot before matching the allow-list.
        if host.endswith('.'):
            host = host[:-1]
        if not host:
            return "it has no host component"
        trusted = _trusted_pcs_hosts()
        if not any(host == t or host.endswith('.' + t) for t in trusted):
            return ("its host '{}' is not in the trusted Intel PCS allow-list "
                    "({}); set the {} environment variable to a comma-separated "
                    "list of additional hostnames to trust it"
                    .format(host, ', '.join(trusted),
                            _EXTRA_TRUSTED_PCS_HOSTS_ENV))
        return None

    @staticmethod
    def _is_safe_pcs_cdp_url(url):
        return PCS._pcs_cdp_url_rejection_reason(url) is None

    def getFileFromUrl(self, url):
        self.clear_errors()

        # The CDP URL is extracted from a server-supplied certificate, so it is
        # attacker-influenceable. Constrain it to Intel PCS HTTPS origins before
        # opening any socket to prevent request forgery / collateral spoofing
        # (mirrors the qcnl is_safe_pcs_cdp_url allow-list).
        reason = self._pcs_cdp_url_rejection_reason(url)
        if reason is not None:
            self.error("Refusing to fetch CRL/collateral from untrusted URL "
                       "'{}': {}.".format(url, reason))
            return None

        os = system()
        if os == 'Windows':
            session = PACSession()
            r = session.get(url)
        else:
            r = requests.get(url, proxies=request.getproxies())

        if self.ApiVersion<3:
            return str(r.content, 'utf-8')
        else:
            return binascii.hexlify(r.content).decode('utf-8')
