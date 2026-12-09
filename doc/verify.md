**1.验证挑战是否完成**  
英文名：verify `异步`  
输入参数
|名|类型|必需|说明|
|---|---|---|---|
|directoryUrl|string|是|ACME目录URL|
|accountKey|string|是|账户私钥|
|authorization|object|是|授权信息对象，`api.getOrderAuthorization`方法返回数组的元素|
|type|string|是|挑战类型，合法值有`http-01`、`dns-01`、`tls-alpn-01`、`dns-persist-01`|

输出参数：`boolean` 验证是否通过