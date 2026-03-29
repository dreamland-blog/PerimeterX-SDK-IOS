# PerimeterX iOS SDK — SSL Pinning 逆向分析流程

## 目标

分析 `PerimeterX_SDK` (arm64 Mach-O dylib) 的 SSL Certificate Pinning 实现，编写 Frida 绕过脚本。

---

## 分析流程

### 第一步：识别 SSL 相关符号

用 `strings` + 关键词过滤，快速定位涉及 SSL/TLS 的类和方法：

```bash
strings PerimeterX_SDK | grep -iE '(ssl|SSL|SecTrust|URLSession|certificate|didReceive.*challenge|serverTrust|pinnedCertificates|pinnedPublicKeys)'
```

**关键发现：**
- `PXURLSessionDelegate` — 实现 `NSURLSessionDelegate`
- `URLSession:didReceiveChallenge:completionHandler:` — SSL challenge 入口
- `PXWebViewNavigationHandler` — WKWebView 层的 challenge 处理
- `PXURLRequestsInterceptor` — NSURLProtocol 子类，拦截请求

### 第二步：提取类名全貌

Swift 类在二进制中使用 mangled name，格式�� `_TtC{模块名长度}{模块名}{类名长度}{类名}`：

```bash
strings PerimeterX_SDK | grep '_Tt' | sort -u
```

得到完整的类列表，用于后续 Frida hook 时精确定位类名。

### 第三步：符号表分析

用 `nm` 导出符号表，筛选 SSL 相关方法的地址：

```bash
nm -m PerimeterX_SDK | grep -iE '(URLSession|challenge|trust|certificate|SSL|intercept)'
```

**关键地址：**

| 地址 | 符号 |
|------|------|
| `0x39d48` | `-[PXURLSessionDelegate URLSession:didReceiveChallenge:completionHandler:]` |
| `0x39e64` | 内部 SSL pin 校验函数（被上面的方法调用） |
| `0x0cabc` | `-[PXWebViewNavigationHandler webView:didReceiveAuthenticationChallenge:completionHandler:]` |
| `0x4e558` | `+[PXURLRequestsInterceptor canInitWithRequest:]` |

### 第四步：反汇编核心函数

用 `otool -tv` 反汇编关键函数，追踪 SSL pinning 的实现逻辑：

```bash
otool -tv PerimeterX_SDK | grep -A 200 "^0000000000039e64"
```

#### 逆向还原的伪代码

```swift
// 地址 0x39e64 — 内部 pin 校验函数
func handleChallenge(_ challenge: NSURLAuthenticationChallenge,
                     completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {

    let host = challenge.protectionSpace.host  // 0x39ea0: [protectionSpace] -> [host]

    // 0x39ed8: 调用 host.contains() 检查域名
    // 0x39efc-0x39f18: 内联构造字符串 "perimeterx.net"
    //   mov x0, #0x6570  -> "pe"
    //   movk x0, #0x6972 -> "ri"
    //   movk x0, #0x656d -> "me"
    //   movk x0, #0x6574 -> "te"
    //   mov x1, #0x7872  -> "rx"
    //   movk x1, #0x6e2e -> ".n"
    //   movk x1, #0x7465 -> "et"

    // 0x39f34: tbz w21, #0x0, default_handling
    guard host.contains("perimeterx.net") else {
        // 0x3a3ac: 非 PX 域名 → 走系统默认处理
        completionHandler(.performDefaultHandling, nil)  // disposition = 1
        return
    }

    let serverTrust = challenge.protectionSpace.serverTrust!  // 0x39f54: [serverTrust]
    let certCount = SecTrustGetCertificateCount(serverTrust)  // 0x39f78

    // 0x39fd4: 遍历证书链
    for i in 0..<certCount {
        let cert = SecTrustGetCertificateAtIndex(serverTrust, i)  // 0x39fdc

        // 创建独立 trust 对象
        let policy = SecPolicyCreateBasicX509()                    // 0x39ff4
        var trust: SecTrust?
        SecTrustCreateWithCertificates(cert, policy, &trust)       // 0x3a00c

        // 提取公钥
        let publicKey = SecTrustCopyPublicKey(trust!)               // 0x3a024
        var error: Unmanaged<CFError>?
        let keyData = SecKeyCopyExternalRepresentation(publicKey, &error)  // 0x3a034

        // SHA-256 哈希公钥数据
        let hash = SHA256(keyData)

        // 0x39fb8: 硬编码的 pin hash
        let pinnedHash = "5792fdea2482cf45cb160bca8bb615a3a33848890e3fdcd29038d9d04a14e9bf"

        // 0x3a2b4-0x3a2e8: 字符串比较
        if hash == pinnedHash {
            // 0x3a408-0x3a43c: pin 匹配 → 接受连接
            let credential = URLCredential(trust: serverTrust)
            completionHandler(.useCredential, credential)  // disposition = 0
            return
        }
    }

    // 所有证书都不匹配 → 拒绝连接
    // 0x3a360-0x3a370
    completionHandler(.cancelAuthenticationChallenge, nil)  // disposition = 2
}
```

### 第五步：提取硬编码 Pin

```bash
# 查找 64 字符的 hex 字符串（SHA-256 hash）
strings PerimeterX_SDK | grep -E '^[0-9a-f]{64}$'
# 结果: 5792fdea2482cf45cb160bca8bb615a3a33848890e3fdcd29038d9d04a14e9bf
```

该 hash 在汇编中通过字面量池加载（`0x39fb8` 处 `adrp + add` 指向 `0x7f000+0xac0`）。

### 第六步：确认域名

内联字符串构造是 Swift 编译器的常见优化，通过 `mov/movk` 指令序列构造短字符串，用 Python 解码：

```python
import struct
x0 = 0x6574_656d_6972_6570  # "perimete" (little-endian)
x1 = 0xee00_7465_6e2e_7872  # "rx.net\xee\x00"
b = struct.pack('<QQ', x0, x1)
print(b.rstrip(b'\x00\xee').decode())  # → "perimeterx.net"
```

---

## SSL Pinning 机制总结

```
┌─────────────────────────────────────────────────────┐
│           NSURLSession / WKWebView                  │
│                    │                                │
│                    ▼                                │
│  URLSession:didReceiveChallenge:completionHandler:  │
│                    │                                │
│          host.contains("perimeterx.net")?           │
│           /                    \                    │
│         YES                    NO                   │
│          │                      │                   │
│    Get serverTrust        PerformDefault (1)        │
│          │                                          │
│    For each cert in chain:                          │
│      SecTrustGetCertificateAtIndex                  │
│      SecTrustCopyPublicKey                          │
│      SecKeyCopyExternalRepresentation               │
│      SHA256(publicKeyData)                          │
│          │                                          │
│    hash == pinned_hash?                             │
│     /           \                                   │
│   YES           NO (all certs)                      │
│    │              │                                 │
│  UseCredential  CancelChallenge                     │
│  (0, cred)      (2, nil)                            │
└────��────────────────────────────────────────────────┘
```

**Pinning 类型**: Public Key Pinning (SPKI SHA-256)
**固定 Hash**: `5792fdea2482cf45cb160bca8bb615a3a33848890e3fdcd29038d9d04a14e9bf`
**目标域名**: `*.perimeterx.net`
**保护层级**:
- `PXURLSessionDelegate` — NSURLSession 层
- `PXWebViewNavigationHandler` — WKWebView 层
- `PXURLRequestsInterceptor` — NSURLProtocol 拦截层

---

## Frida Bypass 策略

核心思路：在 ObjC runtime 层替换 delegate 方法实现，跳过整个 pin 校验逻辑。

| Hook 目标 | 方式 | 效果 |
|-----------|------|------|
| `PXURLSessionDelegate` | `ObjC.implement` 替换 | 直接 `UseCredential` 接受 serverTrust |
| `PXWebViewNavigationHandler` | `ObjC.implement` 替换 | WebView 层同上 |
| `PXURLRequestsInterceptor` | `ObjC.implement` 替换 | NSURLProtocol 层同上 |
| `SecTrustEvaluateWithError` | `Interceptor.attach` | 通用兜底，强制返回 true |

**注意事项**:
- 不要同时使用 `Interceptor.attach` 和 `ObjC.implement` hook 同一方法（会双重调用 completionHandler 导致崩溃）
- 不要同时做 ObjC 方法替换和汇编级 patch（冲突）
- arm64e 设备上 `Interceptor.attach` ��能因 PAC 签名失败，需 try-catch 包裹
- PerimeterX_SDK 可能作为动态库延迟加载，需 hook `dlopen` 等待加载后再 install hooks

---

## 通用分析 Checklist

适用于分析任意 iOS SDK 的 SSL pinning：

1. **`strings` + 关键词** — 找 SSL/Trust/Certificate/Pin 相关字符串
2. **`nm -m` 符号表** — 找 `didReceiveChallenge`、`SecTrust*`、`evaluate` 等方法地址
3. **`otool -tv` 反汇编** — 追踪 challenge handler 的完整逻辑
4. **识别 pinning 类型**:
   - Certificate Pinning: 比较整个证书（`SecCertificateCopyData`）
   - Public Key Pinning: 提取公钥后比较（`SecTrustCopyPublicKey` → `SecKeyCopyExternalRepresentation`）
   - Hash Pinning: 上述数据的 SHA-256
5. **提取 pin 值** — `strings | grep -E '^[0-9a-f]{64}$'`（SHA-256）或 base64 编码
6. **确认域名** — 找 `host.contains()` 或域名字符串
7. **检查多层保护** — NSURLSession delegate、WKWebView delegate、NSURLProtocol
8. **编写 bypass** — 优先 `ObjC.implement` 替换 delegate 方法

---

## Payload 生成与加密分析

### 核心发现：没有真正的加密

PerimeterX iOS SDK **不使用任何加密算法** (无 AES/RSA/ChaCha)。
所谓的 "加密" 实际上是：**JSON → Base64 → URL-encode**。安全性完全依赖 SSL pinning。

### Payload 生成流程

| 函数地址 | 功能 | 输入 → 输出 |
|----------|------|-------------|
| `sub_66518` | 采集设备信息 | → PXDeviceInfo (232 bytes) |
| `sub_5A1DC` | 越狱检测 | → Bool |
| `sub_493E8` | PX 标签选择 | config → "PX315"/"PX325"/... |
| `sub_48FA0` | 检测摘要 | → detection array |
| `sub_4A0D0` | 内部 payload | tag + detections → {"t":..,"d":..} |
| `sub_4949C` | 最终序列化 | inner dict → URL-encoded data |
| `sub_3A9E4` | Dict→URL 编码 | dict → "key=value&key=value" |
| `sub_3AD30` | HTTP 请求构建 | data → POST request |

### 设备信息采集 (sub_66518)

```
UIScreen.mainScreen.bounds          → 屏幕宽高
UIScreen.mainScreen.brightness      → 亮度
UIScreen.mainScreen.maxFPS          → 最大帧率
CTTelephonyNetworkInfo              → 运营商
UIDevice.currentDevice.systemVersion → iOS 版本
UIDevice.currentDevice.name          → 设备名
UIDevice.identifierForVendor         → IDFV (SHA256哈希)
uname().machine                      → 硬件型号
Locale.preferredLanguages            → 语言列表
Date().timeIntervalSince1970         → 时间戳
sub_5A1DC()                          → 越狱状态
sub_66AF0()                          → 电池电量
PXTouchManager                       → 触摸数据
PXDeviceMotionManager                → 陀螺仪数据
```

### 越狱检测 (sub_5A1DC) — 三重检查

1. `NSFileManager.fileExistsAtPath:` → 检查 Cydia、ssh 等路径
2. `fopen("r")` → 尝试读取越狱相关文件
3. 写入测试 → `/private/jailbreak_test` 写入后删除

### PX 标签选择 (sub_493E8)

```
if 有 challenge 数据:          → PX1204
elif 有活跃 session:
    if session_type == 4:      → PX21223
    elif session_type & 0xFC:  → PX21222
    else:                      → PX325
elif 有 bot defender 数据:     → PX329
else (首次联系):               → PX315
```

### 编码管道

```
{"t": "PX315", "d": [...]}        ← 内部 payload (sub_4A0D0)
         │
    JSON 序列化 (NSJSONSerialization)
         │
    Base64 编码 (Data.base64EncodedString)
         │
    包装到外部字典 (sub_4949C):
    {
      "payload": "<base64>",
      "appId":   "PXxxxxxxxx",
      "tag":     "<tag_name>",
      "sid":     "<session_id>",
      "vid":     "<visitor_id>",
      "epId":    "<endpoint_id>"
    }
         │
    URL 编码 (sub_3A9E4): "payload=xxx&appId=xxx&..."
         │
    HTTP POST (sub_3AD30)
    Content-Type: application/x-www-form-urlencoded
    → collector-PXxxx.perimeterx.net/api/v2/collector
```

### 文件列表

| 文件 | 说明 |
|------|------|
| `bypass_perimeterx_ssl.js` | SSL pinning 绕过 Frida 脚本 |
| `px_payload_hook.js` | 设备信息采集 + 编码管道 Hook 脚本 (8个Hook类别) |
| `px_payload_reconstruct.py` | 加密算法还原 Python 脚本 (编码/解码) |
