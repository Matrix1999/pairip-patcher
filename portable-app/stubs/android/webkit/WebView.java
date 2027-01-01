/*
 * PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
 * Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
 * or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
 * and Identity Crisis material apply to that upstream material and are
 * reproduced in NOTICE and THIRD_PARTY_NOTICES.md.
 */

package android.webkit;
import android.content.Context;
import android.view.View;
public class WebView extends View {
    public WebView(Context context) {}
    public void setWebViewClient(WebViewClient client) {}
    public void setWebChromeClient(WebChromeClient client) {}
    public void setDownloadListener(DownloadListener listener) {}
    public WebSettings getSettings() { return new WebSettings(); }
    public void loadDataWithBaseURL(String baseUrl, String data, String mimeType, String encoding, String historyUrl) {}
    public void loadUrl(String url) {}
    public boolean canGoBack() { return false; }
    public void goBack() {}
    public void evaluateJavascript(String script, ValueCallback<String> resultCallback) {}
}
