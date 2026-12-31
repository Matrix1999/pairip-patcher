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
