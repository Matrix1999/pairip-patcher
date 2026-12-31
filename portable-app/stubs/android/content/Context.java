package android.content;
import android.content.res.AssetManager;
import java.io.File;
public class Context {
    public File getFilesDir() { return null; }
    public File getExternalFilesDir(String type) { return null; }
    public AssetManager getAssets() { return null; }
    public void startActivityForResult(Intent intent, int requestCode) {}
    public void runOnUiThread(Runnable action) {}
    public String getPackageName() { return null; }
}
