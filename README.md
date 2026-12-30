# Private AI

一個仿 **Google Gemini** 介面設計的多模型 LLM 對話 Web App，讓你可以在同一個介面中自由設定並隨時切換不同的大語言模型。

## 主要功能

- **Google Gemini 風格 UI**：可收合側邊欄、釘選與搜尋歷史對話、頂部模型快速切換選單、底部圓角膠囊輸入框、淺色 / 深色主題切換。
- **多供應商 LLM 自由設定**：
  - **Google Gemini**（原生 `generativelanguage.googleapis.com` REST + SSE 串流）
  - **OpenAI**（GPT-4.1 / GPT-4o / o4-mini）
  - **Anthropic Claude**（Claude Sonnet 4 / Haiku）
  - **DeepSeek**（支援 `deepseek-reasoner` 思考過程折疊顯示）
  - **OpenRouter / Groq**
  - **Ollama 本機模型**（無需 API Key，預設 `http://localhost:11434/v1`）
  - **任何自訂 OpenAI 相容端點**（vLLM、LM Studio、Together、SiliconFlow、Azure 等）
- **進階體驗**：
  - **自動抓取模型列表** & **一鍵測試連線**
  - **換模型重試**：對同一則提問立即切換另一個 LLM 重新回答以比較效果
  - **Gems 系統角色管理**：自訂多組 System Prompt，跨所有 LLM 共用
  - **語音輸入模式（Voice Input）**：點擊輸入框右下角麥克風（或按 `Alt+V`）啟動即時語音轉文字，支援香港粵語（`yue-Hant-HK`）、繁體中文、普通話、英文及日文，並提供講完自動傳送及無麥克風權限時的模擬語音測試
  - **即時拍照附加（Take Photo）**：點擊輸入框左下角相機按鈕開啟即時鏡頭取景窗，支援前後鏡頭切換與拍照直接附加至多模態對話；若瀏覽器無鏡頭權限亦支援原生裝置相機選擇器或模擬測試相片
  - **可自訂 Logo 與品牌名稱**：直接點擊左上角或歡迎頁面的 Logo（或進入「設定 → 品牌 & Logo」），可更換品牌名稱、8 款向量圖示與配色、上傳自訂圖片（PNG/JPG/SVG/WebP）、輸入圖片網址或設定 Emoji／文字縮寫徽章，即時套用到標題欄、歡迎頁與 AI 對話頭像
  - **多模態附件**：支援上傳圖片（Vision）與文字/程式碼檔案
  - **設定匯入 / 匯出**：支援 JSON 備份（包含 LLM 設定、Gems、自訂 Logo 與語音偏好，預設可選擇不包含 API Key）
  - **開箱即用 Demo 模式**：未填 API Key 時也能體驗完整串流、Markdown、表格與思考過程介面

## 本機啟動方式（含 CORS 代理）

在你的電腦上（需 Node.js 18+）：

```bash
npm start
# 或直接執行 node server.mjs
```

然後在瀏覽器打開 `http://127.0.0.1:3000`。

如果你連接的第三方 API 在瀏覽器直接請求時遇到 CORS 限制，可以在 App 內的 **「設定 → 一般 & 備份」** 勾選 **「本機 CORS 代理伺服器」**（預設路徑 `/api/proxy`），所有請求會經由本機 `server.mjs` 直接串流轉發。

## 安全防護與測試

本專案已通過安全稽核並加入多層防護：
- **SSRF 防護**：`/api/proxy` 透過 DNS 解析檢查封鎖所有私有網段（RFC1918）、雲端中繼資料位址（`169.254.169.254` / `::ffff:169.254.169.254` / `*.internal`）、HTTP 30x 轉址跳轉，且本機迴圈僅允許明確列出的 LLM 連接埠（預設 `11434, 1234, 8000, 8080, 5000, 11435`，可用 `ALLOWED_LOCAL_PORTS` 自訂）。
- **CSRF 與 DNS Rebinding 防護**：驗證 `Host`、`Origin`、`Sec-Fetch-Site` 及自訂標頭 `X-Private-AI-Proxy: 1`。
- **XSS / 注入防護**：嚴格驗證 Markdown 連結、圖片 Base64 白名單（PNG/JPEG/WebP/GIF）、SVG 透過 Canvas 轉成安全 PNG、十六進位色碼驗證、匯入設定檔防 Prototype Pollution 驗證、以及強制設定安全回應標頭（CSP、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`）。
- **DoS 防護**：請求大小上限 `12 MB` 及上游請求逾時控制。

執行自動化安全測試：

```bash
npm test
```

> **私隱說明**：所有 API Key、模型設定與對話紀錄只儲存在你的瀏覽器 `localStorage`，不會上傳到任何第三方伺服器。
