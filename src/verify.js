const axios = require('axios')
const dns = require('dns')
const net = require('net')
const pkijs = require('pkijs')
const tls = require('tls')
const api = require('./api')
const pkg = require('../package.json')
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
async function verify({ directoryUrl, accountKey, authorization, type }) {
  try {
    const domain = authorization.identifier.value
    const challenge = authorization.challenges.find(challenge => challenge.type == type)
    if (type == 'dns-persist-01') {
      const txt = await gettxt('_validation-persist.' + domain)
      if (txt.length == 0) {
        return false
      }
      const accounturl = await api.getAccountUrl({
        directoryUrl: directoryUrl,
        accountKey: accountKey
      })
      for (let i = 0; i < txt.length; i++) {
        const item = txt[i].split(';').map(item => item.trim())
        if (item.includes(challenge['issuer-domain-names'][0]) && item.includes('accounturi=' + accounturl) && (!authorization.wildcard || item.includes('policy=wildcard'))) {
          return true
        }
      }
      return false
    } else {
      const keyauthorization = api.getChallengeKeyAuthorization({
        challenge: challenge,
        accountKey: accountKey
      })
      if (type == 'http-01') {
        const res = await axios.get('http://' + domain + '/.well-known/acme-challenge/' + challenge.token, {
          headers: {
            'User-Agent': pkg.name + '/' + pkg.version
          },
          timeout: 10000,
          maxRedirects: 10
        })
        if (res.status != 200) {
          return false
        }
        if (typeof (res.data) != 'string' || res.data.trimEnd() != keyauthorization) {
          return false
        }
        return true
      }
      if (type == 'dns-01') {
        const txt = await gettxt('_acme-challenge.' + domain)
        if (txt.includes(keyauthorization)) {
          return true
        }
        return false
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
module.exports = {
  verify
}