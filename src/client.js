const axios = require('axios')
const nodecrypto = require('crypto')
const dns = require('dns')
const net = require('net')
const pkijs = require('pkijs')
const tls = require('tls')
const api = require('./api')
const crypto = require('./crypto')
const pkg = require('../package.json')
function hexbase64url(data) {
  return Buffer.from(data, 'hex').toString('base64url')
}
async function getcname(domain, count) {
  if (count > 10) {
    return domain
  }
  try {
    const cnames = await dns.promises.resolveCname(domain)
    if (cnames.length > 0) {
      return await getcname(cnames[0], count + 1)
    }
    return domain
  } catch {
    return domain
  }
}
async function gettxt(domain) {
  const finaldomain = await getcname(domain, 1)
  const txts = await dns.promises.resolveTxt(finaldomain)
  return txts.flat()
}
class AcmeClient {
  #data = {
    directoryUrl: '',
    accountKey: ''
  }
  #cache = {
    directory: null,
    nonce: '',
    accountUrl: ''
  }
  constructor({ directoryUrl, accountKey }) {
    this.#data.directoryUrl = directoryUrl
    this.#data.accountKey = accountKey
  }
  async #getRequest(url) {
    try {
      const res = await axios.get(url, {
        headers: {
          'User-Agent': pkg.name + '/' + pkg.version
        }
      })
      return res.data
    } catch (err) {
      if (err.response) {
        const error = err.response.data
        if (err.response.headers['retry-after']) {
          error.retryAfter = err.response.headers['retry-after']
        }
        throw error
      }
      throw err
    }
  }
  async #getDirectory() {
    if (!this.#cache.directory) {
      this.#cache.directory = await this.#getRequest(this.#data.directoryUrl)
    }
  }
  async #apiRequest({ apiUrl, apiName, privateKey, payload, jwk = false }) {
    try {
      let alg = ''
      let sigalg
      const keyinfo = crypto.getKeyInfo(privateKey)
      if (keyinfo.keyType == 'RSA') {
        alg = 'RS256'
        sigalg = 'sha256'
      }
      if (keyinfo.keyType == 'ECDSA') {
        if (keyinfo.curveName == 'prime256v1') {
          alg = 'ES256'
          sigalg = 'sha256'
        }
        if (keyinfo.curveName == 'secp384r1') {
          alg = 'ES384'
          sigalg = 'sha384'
        }
        if (keyinfo.curveName == 'secp521r1') {
          alg = 'ES512'
          sigalg = 'sha512'
        }
      }
      if (keyinfo.keyType == 'MLDSA') {
        alg = 'ML-DSA-' + keyinfo.dimension
      }
      await this.#getDirectory()
      let apiurl
      if (apiUrl) {
        apiurl = apiUrl
      } else {
        apiurl = this.#cache.directory[apiName]
      }
      const protect = {
        alg: alg,
        url: apiurl
      }
      if (jwk) {
        protect.jwk = nodecrypto.createPublicKey(privateKey).export({
          format: 'jwk'
        })
      } else {
        if (this.#cache.accountUrl) {
          protect.kid = this.#cache.accountUrl
        } else {
          protect.kid = await this.getAccountUrl()
        }
      }
      if (this.#cache.nonce) {
        protect.nonce = this.#cache.nonce
      } else {
        const nonceres = await axios.head(this.#cache.directory.newNonce, {
          headers: {
            'User-Agent': pkg.name + '/' + pkg.version
          }
        })
        protect.nonce = nonceres.headers['replay-nonce']
      }
      const encodedprotect = Buffer.from(JSON.stringify(protect)).toString('base64url')
      const encodedpayload = Buffer.from(JSON.stringify(payload)).toString('base64url')
      const signature = nodecrypto.sign(sigalg, Buffer.from(encodedprotect + '.' + encodedpayload), {
        key: privateKey,
        dsaEncoding: 'ieee-p1363'
      }).toString('base64url')
      this.#cache.nonce = ''
      const response = await axios.post(apiurl, {
        protected: encodedprotect,
        payload: encodedpayload,
        signature: signature
      }, {
        headers: {
          'Content-Type': 'application/jose+json',
          'User-Agent': pkg.name + '/' + pkg.version
        }
      })
      if (response.headers['replay-nonce']) {
        this.#cache.nonce = response.headers['replay-nonce']
      }
      const res = {
        data: response.data
      }
      if (response.headers['retry-after']) {
        res.retryAfter = response.headers['retry-after']
      }
      if (response.headers.location) {
        res.locationUrl = response.headers.location
      }
      return res
    } catch (err) {
      if (err.response) {
        const error = err.response.data
        if (err.response.headers['retry-after']) {
          error.retryAfter = err.response.headers['retry-after']
        }
        throw error
      }
      throw err
    }
  }
  async getDirectoryMeta() {
    await this.#getDirectory()
    return this.#cache.directory.meta
  }
  async newAccount({ contact, eabMacKey, eabKeyId }) {
    const payload = {
      termsOfServiceAgreed: true
    }
    if (contact) {
      payload.contact = contact
    }
    if (eabMacKey && eabKeyId) {
      await this.#getDirectory()
      const jwk = nodecrypto.createPublicKey(this.#data.accountKey).export({
        format: 'jwk'
      })
      const encodedpayload = Buffer.from(JSON.stringify(jwk)).toString('base64url')
      const encodedprotect = Buffer.from(JSON.stringify({
        alg: 'HS256',
        kid: eabKeyId,
        url: this.#cache.directory.newAccount
      })).toString('base64url')
      const signature = nodecrypto.createHmac('sha256', Buffer.from(eabMacKey, 'base64')).update(encodedprotect + '.' + encodedpayload).digest('base64url')
      payload.externalAccountBinding = {
        protected: encodedprotect,
        payload: encodedpayload,
        signature: signature
      }
    }
    const res = await this.#apiRequest({
      apiName: 'newAccount',
      privateKey: this.#data.accountKey,
      payload: payload,
      jwk: true
    })
    return {
      accountUrl: res.locationUrl,
      accountInfo: res.data
    }
  }
  async getAccountUrl() {
    if (!this.#cache.accountUrl) {
      const res = await this.#apiRequest({
        apiName: 'newAccount',
        privateKey: this.#data.accountKey,
        payload: {
          onlyReturnExisting: true
        },
        jwk: true
      })
      this.#cache.accountUrl = res.locationUrl
    }
    return this.#cache.accountUrl
  }
  async getAccountInfo() {
    const res = await this.#apiRequest({
      apiName: 'newAccount',
      privateKey: this.#data.accountKey,
      payload: {
        onlyReturnExisting: true
      },
      jwk: true
    })
    return res.data
  }
  async updateAccountKey(newAccountKey) {
    let alg = ''
    let sigalg
    const keyinfo = crypto.getKeyInfo(newAccountKey)
    if (keyinfo.keyType == 'RSA') {
      alg = 'RS256'
      sigalg = 'sha256'
    }
    if (keyinfo.keyType == 'ECDSA') {
      if (keyinfo.curveName == 'prime256v1') {
        alg = 'ES256'
        sigalg = 'sha256'
      }
      if (keyinfo.curveName == 'secp384r1') {
        alg = 'ES384'
        sigalg = 'sha384'
      }
      if (keyinfo.curveName == 'secp521r1') {
        alg = 'ES512'
        sigalg = 'sha512'
      }
    }
    if (keyinfo.keyType == 'MLDSA') {
      alg = 'ML-DSA-' + keyinfo.dimension
    }
    const oldjwk = nodecrypto.createPublicKey(this.#data.accountKey).export({
      format: 'jwk'
    })
    const newjwk = nodecrypto.createPublicKey(newAccountKey).export({
      format: 'jwk'
    })
    await this.#getDirectory()
    const protect = Buffer.from(JSON.stringify({
      alg: alg,
      jwk: newjwk,
      url: this.#cache.directory.keyChange
    })).toString('base64url')
    const accounturl = await this.getAccountUrl()
    const payload = Buffer.from(JSON.stringify({
      account: accounturl,
      oldKey: oldjwk
    })).toString('base64url')
    const signature = nodecrypto.sign(sigalg, Buffer.from(protect + '.' + payload), {
      key: newAccountKey,
      dsaEncoding: 'ieee-p1363'
    }).toString('base64url')
    await this.#apiRequest({
      apiName: 'keyChange',
      privateKey: this.#data.accountKey,
      payload: {
        protected: protect,
        payload: payload,
        signature: signature
      }
    })
    this.#data.accountKey = newAccountKey
  }
  async updateAccountContact(contact) {
    const accounturl = await this.getAccountUrl()
    await this.#apiRequest({
      apiUrl: accounturl,
      privateKey: this.#data.accountKey,
      payload: {
        contact: contact
      }
    })
  }
  async deactivateAccount() {
    const accounturl = await this.getAccountUrl()
    await this.#apiRequest({
      apiUrl: accounturl,
      privateKey: this.#data.accountKey,
      payload: {
        status: 'deactivated'
      }
    })
  }
  async newOrder({ domains, profile, notBefore, notAfter, replaceCertificate }) {
    const identifiers = domains.map(item => {
      if (net.isIP(item)) {
        return {
          type: 'ip',
          value: item
        }
      }
      return {
        type: 'dns',
        value: item
      }
    })
    const payload = {
      identifiers: identifiers
    }
    if (profile) {
      payload.profile = profile
    }
    if (notBefore) {
      payload.notBefore = notBefore
    }
    if (notAfter) {
      payload.notAfter = notAfter
    }
    if (replaceCertificate) {
      const replacecertificateinfo = crypto.getCertificateInfo(replaceCertificate)[0]
      const replacecertificateidentifier = hexbase64url(replacecertificateinfo.authorityKeyIdentifier) + '.' + hexbase64url(replacecertificateinfo.serialNumber)
      payload.replaces = replacecertificateidentifier
    }
    const res = await this.#apiRequest({
      apiName: 'newOrder',
      privateKey: this.#data.accountKey,
      payload: payload
    })
    return {
      orderUrl: res.locationUrl,
      orderInfo: res.data
    }
  }
  async finalizeOrder({ orderUrl, csr }) {
    const csrout = csr.replace(/-----BEGIN CERTIFICATE REQUEST-----/g, '').replace(/-----END CERTIFICATE REQUEST-----/g, '').replace(/\s/g, '')
    const orderres = await api.getOrderInfo(orderUrl)
    const res = await this.#apiRequest({
      apiUrl: orderres.finalize,
      privateKey: this.#data.accountKey,
      payload: {
        csr: Buffer.from(csrout, 'base64').toString('base64url')
      }
    })
    return res.retryAfter
  }
  async deactivateAuthorization(authorizationUrl) {
    await this.#apiRequest({
      apiUrl: authorizationUrl,
      privateKey: this.#data.accountKey,
      payload: {
        status: 'deactivated'
      }
    })
  }
  getChallengeKeyAuthorization(challenge) {
    const jwk = nodecrypto.createPublicKey(this.#data.accountKey).export({
      format: 'jwk'
    })
    const res = Object.keys(jwk).sort().reduce((result, k) => {
      result[k] = jwk[k]
      return result
    }, {})
    const thumbprint = nodecrypto.createHash('sha256').update(JSON.stringify(res)).digest('base64url')
    const keyauthorization = challenge.token + '.' + thumbprint
    if (challenge.type == 'http-01') {
      return keyauthorization
    }
    if (challenge.type == 'dns-01') {
      return nodecrypto.createHash('sha256').update(keyauthorization).digest('base64url')
    }
    if (challenge.type == 'tls-alpn-01') {
      return nodecrypto.createHash('sha256').update(keyauthorization).digest()
    }
  }
  async getChallengeKeyAuthorizationEx({ authorization, type }) {
    const challenge = authorization.challenges.find(challenge => challenge.type == type)
    if (type == 'dns-persist-01') {
      const arr = []
      arr.push(challenge['issuer-domain-names'][0])
      const accounturl = await this.getAccountUrl()
      arr.push('accounturi=' + accounturl)
      if (authorization.wildcard) {
        arr.push('policy=wildcard')
      }
      return arr.join(';')
    } else {
      return this.getChallengeKeyAuthorization(challenge, this.#data.accountKey)
    }
  }
  async respondChallenge(challengeUrl) {
    const res = await this.#apiRequest({
      apiUrl: challengeUrl,
      privateKey: this.#data.accountKey,
      payload: {}
    })
    return res.retryAfter
  }
  async getCertificateRenewalInfo(certificate) {
    await this.#getDirectory()
    const certificateinfo = crypto.getCertificateInfo(certificate)[0]
    return await this.#getRequest(this.#cache.directory.renewalInfo + '/' + hexbase64url(certificateinfo.authorityKeyIdentifier) + '.' + hexbase64url(certificateinfo.serialNumber))
  }
  async revokeCertificate({ certificateKey, certificate, reason }) {
    const certificateout = crypto.extractCertificates(certificate)[0].replace(/-----BEGIN CERTIFICATE-----/g, '').replace(/-----END CERTIFICATE-----/g, '').replace(/\s/g, '')
    const payload = {
      certificate: Buffer.from(certificateout, 'base64').toString('base64url')
    }
    if (Number.isInteger(reason)) {
      payload.reason = reason
    }
    if (this.#data.accountKey) {
      await this.#apiRequest({
        apiName: 'revokeCert',
        privateKey: this.#data.accountKey,
        payload: payload
      })
    }
    if (certificateKey) {
      await this.#apiRequest({
        apiName: 'revokeCert',
        privateKey: certificateKey,
        payload: payload,
        jwk: true
      })
    }
  }
  async verify({ authorization, type }) {
    try {
      const domain = authorization.identifier.value
      const challenge = authorization.challenges.find(challenge => challenge.type == type)
      if (type == 'dns-persist-01') {
        const txt = await gettxt('_validation-persist.' + domain)
        if (txt.length == 0) {
          return false
        }
        const accounturl = await this.getAccountUrl()
        for (let i = 0; i < txt.length; i++) {
          const item = txt[i].split(';').map(item => item.trim())
          if (item.includes(challenge['issuer-domain-names'][0]) && item.includes('accounturi=' + accounturl) && (!authorization.wildcard || item.includes('policy=wildcard'))) {
            return true
          }
        }
      } else {
        const keyauthorization = this.getChallengeKeyAuthorization(challenge)
        if (type == 'http-01') {
          const res = await axios.get('http://' + domain + '/.well-known/acme-challenge/' + challenge.token, {
            headers: {
              'User-Agent': pkg.name + '/' + pkg.version
            },
            timeout: 10000,
            maxRedirects: 10
          })
          if (res.status == 200 && typeof (res.data) == 'string' && res.data.trimEnd() == keyauthorization) {
            return true
          }
        }
        if (type == 'dns-01') {
          const txt = await gettxt('_acme-challenge.' + domain)
          if (txt.includes(keyauthorization)) {
            return true
          }
        }
        if (type == 'tls-alpn-01') {
          return new Promise((resolve) => {
            const socket = tls.connect({
              host: domain,
              port: 443,
              servername: domain,
              ALPNProtocols: ['acme-tls/1'],
              rejectUnauthorized: false
            }, () => {
              try {
                if (socket.remotePort != 443) {
                  socket.destroy()
                  resolve(false)
                }
                if (socket.alpnProtocol != 'acme-tls/1') {
                  socket.destroy()
                  resolve(false)
                }
                const certificate = socket.getPeerCertificate()
                const isip = net.isIP(domain)
                if (!isip && certificate.subjectaltname != 'DNS:' + domain) {
                  socket.destroy()
                  resolve(false)
                }
                if (isip && certificate.subjectaltname != 'IP:' + domain) {
                  socket.destroy()
                  resolve(false)
                }
                const pkicertificate = pkijs.Certificate.fromBER(certificate.raw)
                if (!pkicertificate.extensions) {
                  socket.destroy()
                  resolve(false)
                }
                const ext = pkicertificate.extensions.find(item => item.extnID == '1.3.6.1.5.5.7.1.31' && item.critical)
                if (!ext) {
                  socket.destroy()
                  resolve(false)
                }
                if (!Buffer.from(ext.extnValue.valueBlock.value[0].valueBlock.valueHexView).equals(keyauthorization)) {
                  socket.destroy()
                  resolve(false)
                }
                socket.destroy()
                resolve(true)
              } catch {
                socket.destroy()
                resolve(false)
              }
            })
            socket.on('error', () => {
              socket.destroy()
              resolve(false)
            })
            socket.setTimeout(10000, () => {
              socket.destroy()
              resolve(false)
            })
          })
        }
      }
      return false
    } catch {
      return false
    }
  }
}
module.exports = {
  AcmeClient
}