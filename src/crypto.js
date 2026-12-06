const asn1js = require('asn1js')
const crypto = require('crypto')
const net = require('net')
const pkijs = require('pkijs')
function generateRSAKeyPair(keybits = 2048) {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: keybits,
    publicKeyEncoding: {
      type: 'spki',
      format: 'pem'
    },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem'
    }
  })
}
function generateECDSAKeyPair(curvename = 'prime256v1') {
  return crypto.generateKeyPairSync('ec', {
    namedCurve: curvename,
    publicKeyEncoding: {
      type: 'spki',
      format: 'pem'
    },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem'
    }
  })
}
function generateMLDSAKeyPair(dimension = 65) {
  return crypto.generateKeyPairSync('ml-dsa-' + dimension, {
    publicKeyEncoding: {
      type: 'spki',
      format: 'pem'
    },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem'
    }
  })
}
function getKeyInfo(key) {
  const isprivate = key.includes('-----BEGIN PRIVATE KEY-----')
  const ispublic = key.includes('-----BEGIN PUBLIC KEY-----')
  if (isprivate) {
    const keyinfo = crypto.createPrivateKey(key)
    if (keyinfo.asymmetricKeyType == 'rsa') {
      return {
        keyType: 'RSA',
        keyBits: keyinfo.asymmetricKeyDetails.modulusLength,
        isPrivate: isprivate,
        isPublic: ispublic
      }
    }
    if (keyinfo.asymmetricKeyType == 'ec') {
      return {
        keyType: 'ECDSA',
        curveName: keyinfo.asymmetricKeyDetails.namedCurve,
        isPrivate: isprivate,
        isPublic: ispublic
      }
    }
    if (keyinfo.asymmetricKeyType.startsWith('ml-dsa-')) {
      return {
        keyType: 'MLDSA',
        dimension: Number(keyinfo.asymmetricKeyType.split('-')[2]),
        isPrivate: isprivate,
        isPublic: ispublic
      }
    }
  }
  if (ispublic) {
    const keyinfo = crypto.createPublicKey(key)
    if (keyinfo.asymmetricKeyType == 'rsa') {
      return {
        keyType: 'RSA',
        keyBits: keyinfo.asymmetricKeyDetails.modulusLength,
        isPrivate: isprivate,
        isPublic: ispublic
      }
    }
    if (keyinfo.asymmetricKeyType == 'ec') {
      return {
        keyType: 'ECDSA',
        curveName: keyinfo.asymmetricKeyDetails.namedCurve,
        isPrivate: isprivate,
        isPublic: ispublic
      }
    }
    if (keyinfo.asymmetricKeyType.startsWith('ml-dsa-')) {
      return {
        keyType: 'MLDSA',
        dimension: Number(keyinfo.asymmetricKeyType.split('-')[2]),
        isPrivate: isprivate,
        isPublic: ispublic
      }
    }
  }
}
function generateCsr({ commonName, subjectAltName, privateKey }) {
  const commonname = commonName || subjectAltName[0]
  if (commonname && !subjectAltName.includes(commonname)) {
    subjectAltName.unshift(commonname)
  }
  let sigalg
  let sigalgoid = ''
  const keyinfo = getKeyInfo(privateKey)
  if (keyinfo.keyType == 'RSA') {
    sigalg = 'sha256'
    sigalgoid = '1.2.840.113549.1.1.11'
  }
  if (keyinfo.keyType == 'ECDSA') {
    if (keyinfo.curveName == 'prime256v1') {
      sigalg = 'sha256'
      sigalgoid = '1.2.840.10045.4.3.2'
    }
    if (keyinfo.curveName == 'secp384r1') {
      sigalg = 'sha384'
      sigalgoid = '1.2.840.10045.4.3.3'
    }
    if (keyinfo.curveName == 'secp521r1') {
      sigalg = 'sha512'
      sigalgoid = '1.2.840.10045.4.3.4'
    }
  }
  if (keyinfo.keyType == 'MLDSA') {
    if (keyinfo.dimension == 44) {
      sigalgoid = '2.16.840.1.101.3.4.3.17'
    }
    if (keyinfo.dimension == 65) {
      sigalgoid = '2.16.840.1.101.3.4.3.18'
    }
    if (keyinfo.dimension == 87) {
      sigalgoid = '2.16.840.1.101.3.4.3.19'
    }
  }
  const publickey = crypto.createPublicKey(privateKey).export({
    type: 'spki',
    format: 'der'
  })
  const subject = new asn1js.Sequence({
    value: [
      new asn1js.Set({
        value: [
          new asn1js.Sequence({
            value: [
              new asn1js.ObjectIdentifier({
                value: '2.5.4.3'
              }),
              new asn1js.Utf8String({
                value: commonname
              })
            ]
          })
        ]
      })
    ]
  })
  const spki = asn1js.fromBER(publickey).result
  function ipv6buffer(ip) {
    const result = Buffer.alloc(16)
    let fullparts = []
    const parts = ip.split(':')
    const emptyindex = parts.indexOf('')
    if (emptyindex != -1) {
      const left = parts.slice(0, emptyindex).filter(item => item)
      const right = parts.slice(emptyindex + 1).filter(item => item)
      const missingcount = 8 - (left.length + right.length)
      const middle = new Array(missingcount).fill('0')
      fullparts = left.concat(middle).concat(right)
    } else {
      fullparts = parts
    }
    for (let i = 0; i < 8; i++) {
      const val = parseInt(fullparts[i], 16) || 0
      result.writeUInt16BE(val, i * 2)
    }
    return result
  }
  const san = new asn1js.Sequence({
    value: subjectAltName.map(item => {
      const ipversion = net.isIP(item)
      if (ipversion == 0) {
        return new asn1js.Primitive({
          idBlock: {
            tagClass: 3,
            tagNumber: 2
          },
          valueHex: Buffer.from(item)
        })
      }
      if (ipversion == 4) {
        return new asn1js.Primitive({
          idBlock: {
            tagClass: 3,
            tagNumber: 7
          },
          valueHex: Buffer.from(item.split('.').map(item => Number(item)))
        })
      }
      if (ipversion == 6) {
        return new asn1js.Primitive({
          idBlock: {
            tagClass: 3,
            tagNumber: 7
          },
          valueHex: ipv6buffer(item)
        })
      }
    })
  })
  const sanext = new asn1js.Sequence({
    value: [
      new asn1js.ObjectIdentifier({
        value: '2.5.29.17'
      }),
      new asn1js.OctetString({
        valueHex: san.toBER()
      })
    ]
  })
  const attr = new asn1js.Sequence({
    value: [
      new asn1js.ObjectIdentifier({
        value: '1.2.840.113549.1.9.14'
      }),
      new asn1js.Set({
        value: [
          new asn1js.Sequence({
            value: [sanext]
          })
        ]
      })
    ]
  })
  const cri = new asn1js.Sequence({
    value: [
      new asn1js.Integer({
        value: 0
      }),
      subject,
      spki,
      new asn1js.Constructed({
        idBlock: {
          tagClass: 3,
          tagNumber: 0
        },
        value: [attr]
      })
    ]
  })
  const csr = new asn1js.Sequence({
    value: [
      cri,
      new asn1js.Sequence({
        value: [
          new asn1js.ObjectIdentifier({
            value: sigalgoid
          })
        ]
      }),
      new asn1js.BitString({
        valueHex: crypto.sign(sigalg, cri.toBER(), privateKey)
      })
    ]
  })
  return '-----BEGIN CERTIFICATE REQUEST-----\n' + Buffer.from(csr.toBER()).toString('base64') + '\n-----END CERTIFICATE REQUEST-----'
}
function getCsrInfo(csrpem) {
  const csrder = Buffer.from(csrpem.replace(/-----BEGIN CERTIFICATE REQUEST-----/g, '').replace(/-----END CERTIFICATE REQUEST-----/g, '').replace(/\s/g, ''), 'base64')
  const result = {
    commonName: '',
    subjectAltName: [],
    publicKey: '',
    signatureAlgorithm: ''
  }
  const oidmap = {
    '1.2.840.10045.4.1': 'sha1WithECDSA',
    '1.2.840.10045.4.3.1': 'sha224WithECDSA',
    '1.2.840.10045.4.3.2': 'sha256WithECDSA',
    '1.2.840.10045.4.3.3': 'sha384WithECDSA',
    '1.2.840.10045.4.3.4': 'sha512WithECDSA',
    '2.16.840.1.101.3.4.3.9': 'sha3-224WithECDSA',
    '2.16.840.1.101.3.4.3.10': 'sha3-256WithECDSA',
    '2.16.840.1.101.3.4.3.11': 'sha3-384WithECDSA',
    '2.16.840.1.101.3.4.3.12': 'sha3-512WithECDSA',
    '1.2.840.10040.4.3': 'sha1WithDSA',
    '2.16.840.1.101.3.4.3.1': 'sha224WithDSA',
    '2.16.840.1.101.3.4.3.2': 'sha256WithDSA',
    '1.2.840.1.101.3.4.3.3': 'sha384WithDSA',
    '1.2.840.1.101.3.4.3.4': 'sha512WithDSA',
    '2.16.840.1.101.3.4.3.5': 'sha3-224WithDSA',
    '2.16.840.1.101.3.4.3.6': 'sha3-256WithDSA',
    '2.16.840.1.101.3.4.3.7': 'sha3-384WithDSA',
    '2.16.840.1.101.3.4.3.8': 'sha3-512WithDSA',
    '1.2.840.113549.1.1.2': 'md2WithRSA',
    '1.2.840.113549.1.1.3': 'md4WithRSA',
    '1.2.840.113549.1.1.4': 'md5WithRSA',
    '1.3.36.3.3.1.2': 'ripemd160WithRSA',
    '1.2.840.113549.1.1.5': 'sha1WithRSA',
    '1.2.840.113549.1.1.11': 'sha256WithRSA',
    '1.2.840.113549.1.1.12': 'sha384WithRSA',
    '1.2.840.113549.1.1.13': 'sha512WithRSA',
    '1.2.840.113549.1.1.14': 'sha224WithRSA',
    '1.2.840.113549.1.1.15': 'sha512-224WithRSA',
    '1.2.840.113549.1.1.16': 'sha512-256WithRSA',
    '1.2.156.10197.1.504': 'sm3WithRSA',
    '2.16.840.1.101.3.4.3.13': 'sha3-224WithRSA',
    '2.16.840.1.101.3.4.3.14': 'sha3-256WithRSA',
    '2.16.840.1.101.3.4.3.15': 'sha3-384WithRSA',
    '2.16.840.1.101.3.4.3.16': 'sha3-512WithRSA',
    '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
    '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
    '2.16.840.1.101.3.4.3.19': 'ML-DSA-87'
  }
  const asn1res = asn1js.fromBER(csrder)
  const subject = asn1res.result.valueBlock.value[0].valueBlock.value[1].valueBlock.value
  const cn = subject.find(item => item.valueBlock.value[0].valueBlock.value[0].valueBlock.toString() == '2.5.4.3')
  if (cn) {
    result.commonName = cn.valueBlock.value[0].valueBlock.value[1].valueBlock.value
  }
  result.publicKey = '-----BEGIN PUBLIC KEY-----\n' + Buffer.from(asn1res.result.valueBlock.value[0].valueBlock.value[2].valueBeforeDecodeView).toString('base64') + '\n-----END PUBLIC KEY-----'
  const sigalgoid = asn1res.result.valueBlock.value[1].valueBlock.value[0].valueBlock.toString()
  result.signatureAlgorithm = oidmap[sigalgoid] || sigalgoid
  const extattr = asn1res.result.valueBlock.value[0].valueBlock.value[3].valueBlock.value.find(item => item.valueBlock.value[0].valueBlock.toString() == '1.2.840.113549.1.9.14')
  if (extattr) {
    const ext = extattr.valueBlock.value[1].valueBlock.value[0].valueBlock.value[0].valueBlock.value
    const sanindex = ext.findIndex(item => item.valueBlock.toString() == '2.5.29.17')
    if (sanindex != -1) {
      ext[sanindex + 1].valueBlock.value[0].valueBlock.value.forEach(item => {
        const tag = item.valueBeforeDecodeView[0]
        if (tag == 0x82) {
          result.subjectAltName.push(Buffer.from(item.valueBlock.valueHexView).toString())
        }
        if (tag == 0x87) {
          const iplength = item.valueBlock.valueHexView.length
          if (iplength == 4) {
            result.subjectAltName.push(item.valueBlock.valueHexView.join('.'))
          }
          if (iplength == 16) {
            const ipvaluebuffer = Buffer.from(item.valueBlock.valueHexView)
            const parts = []
            for (let i = 0; i < 16; i += 2) {
              parts.push(ipvaluebuffer.readUInt16BE(i).toString(16))
            }
            result.subjectAltName.push(parts.join(':').replace(/(^|:)(0:)+/g, '::').replace(/::+/g, '::'))
          }
        }
      })
    }
  }
  return result
}
function extractCertificates(certificate) {
  const regex = /-----BEGIN CERTIFICATE-----[[\s\S]*?-----END CERTIFICATE-----/g
  const matches = certificate.match(regex)
  if (!matches) {
    return []
  }
  return matches
}
function getCertificateInfo(certificatein) {
  const certificates = extractCertificates(certificatein)
  const certificatesinfo = []
  certificates.forEach(item => {
    const certificate = new crypto.X509Certificate(item)
    let commonname = ''
    try {
      commonname = certificate.subject.match(/CN=([^,\\\n]+)/)[1]
    } catch {
    }
    let subjectaltname = []
    if (certificate.subjectAltName) {
      subjectaltname = certificate.subjectAltName.match(/:(.*?)(?=,|$)/g).map(match => match.slice(1).trim())
    }
    const pkicertificate = pkijs.Certificate.fromBER(certificate.raw)
    certificatesinfo.push({
      commonName: commonname,
      subjectAltName: subjectaltname,
      issuerCommonName: certificate.issuer.match(/CN=([^,\\\n]+)/)[1],
      startDate: new Date(certificate.validFrom),
      endDate: new Date(certificate.validTo),
      authorityKeyIdentifier: Buffer.from(pkicertificate.extensions.find(item => item.extnID == '2.5.29.35').parsedValue.keyIdentifier.valueBlock.valueHexView).toString('hex'),
      serialNumber: certificate.serialNumber.toLowerCase()
    })
  })
  return certificatesinfo
}
module.exports = {
  generateRSAKeyPair,
  generateECDSAKeyPair,
  generateMLDSAKeyPair,
  getKeyInfo,
  generateCsr,
  getCsrInfo,
  extractCertificates,
  getCertificateInfo
}