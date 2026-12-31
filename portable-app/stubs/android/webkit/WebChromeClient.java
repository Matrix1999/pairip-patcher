package android.webkit;
import android.net.Uri;
public class WebChromeClient {
    public static abstract class FileChooserParams {}
    public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> filePathCallback, FileChooserParams params) { return false; }
}
