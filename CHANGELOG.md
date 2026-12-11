**v2.1.2（2026.12.11）**  
1.`F` 修复`client`、`verify`模块`verify`方法`tls-alpn-01`类型挑战验证逻辑未校验证书有效期  
**v2.1.1（2026.12.10）**  
1.`F` 修复`api`模块`getChallengeKeyAuthorizationEx`方法非`dns-persist-01`类型挑战会异常  
**v2.1.0（2026.12.9）**  
1.`A` 新增`client`模块  
2.`U` 优化`README.md`文件中的文本表述  
**v2.0.0（2026.12.9）**  
1.`U` `api`模块返回`success`的方法输出参数调整  
2.`U` `api`模块`finalizeOrder`、`respondChallenge`方法输出参数调整  
3.`U` `verify`模块`verify`方法输入、输出参数调整，`type`入参合法值新增`tls-alpn-01`、`dns-persist-01`  
4.`F` 修复`api`模块`getChallengeKeyAuthorization`、`getChallengeKeyAuthorizationEx`方法`tls-alpn-01`类型挑战输出参数错误  
**v1.3.3（2026.12.8）**  
1.`F` 修复`api`模块`getOrderCertificate`方法会异常  
**v1.3.2（2026.12.7）**  
1.`F` 修复`api`模块`getOrderCertificateEx`方法输出参数`allReady`字段可能错误  
**v1.3.1（2026.11.24）**  
1.`U` `api`模块`getOrderCertificateEx`方法`certificates`数组元素对象新增`retryAfter`字段  
2.`F` `api`模块`updateAccountKey`、`crypto`模块`getCsrInfo`方法未支持`MLDSA`类型密钥  
3.`F` 修复`crypto`模块`generateCsr`方法逻辑错误  
**v1.3.0（2026.11.23）**  
1.`A` `api`模块新增`getOrderCertificateEx`方法  
2.`U` `api`模块支持`MLDSA`类型密钥  
**v1.2.3（2026.9.29）**  
1.`F` 修复`api`模块`getChallengeKeyAuthorizationEx`方法`dns-persist-01`类型挑战输出参数错误  
**v1.2.2（2026.9.29）**  
1.`F` 修复`api`模块`getChallengeKeyAuthorizationEx`方法`dns-persist-01`类型挑战输出参数错误  
**v1.2.1（2026.7.14）**  
1.`F` 修复`api`模块`getChallengeKeyAuthorizationEx`方法文档描述错误  
**v1.2.0（2026.6.6）**  
1.`A` `api`模块新增`getChallengeKeyAuthorizationEx`方法  
1.`A` `crypto`模块新增`generateMLDSAKeyPair`方法  
**v1.1.0（2026.1.23）**  
1.`U` `verify`模块`verify`方法`type`入参合法值移除`tls-alpn-01`  
**v1.0.19（2026.1.22）**  
1.`F` 修复`api`模块`getChallengeKeyAuthorization`方法逻辑错误  
1.`F` 修复`User-Agent`请求头构造逻辑错误  
**v1.0.18（2026.1.22）**  
1.`F` 修复jws构造逻辑错误  
**v1.0.17（2026.1.21）**  
1.`F` 微调代码风格  
**v1.0.16（2025.11.14）**  
1.`U` `updatelog.md`文件更名为`CHANGELOG.md`  
**v1.0.15（2025.10.14）**  
1.`F` 修复`crypto`模块`getCsrInfo`方法如果CSR无备用名`subjectAltName`会异常  
**v1.0.14（2025.6.7）**  
1.`F` 删除`api.md`文件最后的两个无用空格  
**v1.0.13（2025.4.26）**  
1.`F` 修复`crypto`模块`getCertificateInfo`方法如果证书无公用名`CN`会异常  
**v1.0.12（2025.4.6）**  
1.`F` 移除`api`模块重复的`getAccountUrl`方法  
**v1.0.11（2025.3.19）**  
1.`F` 修改`crypto`模块`getCertificateInfo`方法获取`startDate`、`endDate`的逻辑以兼容低于`23.0.0`的`Nodejs`版本  
**v1.0.10（2025.3.6）**  
1.`F` 修复`api`模块`getOrderCertificate`方法未输出替代证书  
**v1.0.9（2025.3.5）**  
1.`F` 修复`api`模块`getAccountUrl`方法未导出  
**v1.0.8（2025.3.5）**  
1.`U` 优化`api.md`文件中的文本表述  
**v1.0.7（2025.3.5）**  
1.`A` `api`模块新增`getAccountUrl`方法  
2.`U` `api`模块`getOrderAuthorizations`方法更名为`getOrderAuthorization`  
**v1.0.6（2025.3.2）**  
1.`U` `api`模块`newOrder`方法新增输入参数`replaceCertificate`  
2.`F` `verify`模块`verify`方法验证失败输出`fail`而非抛出`fail`  
**v1.0.5（2025.2.14）**  
1.`F` 修复判断输入参数是否传递的逻辑  
**v1.0.4（2025.2.4）**  
1.`U` 优化`.md`文件中的文本表述  
**v1.0.3（2025.2.4）**  
1.`U` 优化`README.md`文件中的文本表述  
**v1.0.2（2025.2.4）**  
1.`U` 优化`.md`文件中的文本表述  
**v1.0.1（2025.2.3）**  
1.`U` `api`模块`updateAccountContact`方法成功输出`'success'`  
2.`F` 验证`type`为`dns-01`挑战时未递归解析CNAME记录、未使用`_acme-challenge`子域  
3.`F` `.md`文件中文本未换行  
**v1.0.0（2025.2.3）**  
1.`A` 第一版本