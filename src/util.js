const dns = require('dns')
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
module.exports = {
  hexbase64url,
  gettxt
}