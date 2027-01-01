package io.webloganalyzer.companion;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.view.WindowManager;
import android.widget.*;
import java.net.URI;
import javax.net.ssl.HttpsURLConnection;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private EditText host, key;
    private TextView status;
    private int generation;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        ScrollView scroll = new ScrollView(this);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        int pad = (int)(24*getResources().getDisplayMetrics().density);
        column.setPadding(pad,2*pad,pad,pad);
        TextView title = new TextView(this);
        title.setText("Web Log Analyzer");
        title.setTextSize(26);
        column.addView(title);
        TextView help = new TextView(this);
        help.setText("Team overview\nVerify the HTTPS address with your administrator before entering a viewer key.");
        help.setPadding(0,pad,0,pad);
        column.addView(help);
        host = new EditText(this);
        host.setHint("https://console.example");
        host.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        column.addView(host);
        key = new EditText(this);
        key.setHint("Viewer key");
        key.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        key.setSaveEnabled(false);
        key.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
        column.addView(key);
        Button read = new Button(this);
        read.setText("Check status");
        read.setOnClickListener(v -> refresh());
        column.addView(read);
        status = new TextView(this);
        status.setTextSize(18);
        column.addView(status);
        Button clear = new Button(this);
        clear.setText("Clear session");
        clear.setOnClickListener(v -> clear());
        column.addView(clear);
        scroll.addView(column);
        setContentView(scroll);
    }
    private void clear() {
        generation++;
        key.setText("");
        status.setText("");
    }
    @Override protected void onStop() { clear(); super.onStop(); }

    private void refresh() {
        final String origin = host.getText().toString().trim();
        final String secret = key.getText().toString();
        clear();
        final int ticket = generation;
        if (!origin.matches("https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?") || secret.trim().isEmpty()) {
            status.setText("Enter an HTTPS origin and viewer key.");
            return;
        }
        status.setText("Checking…");
        new Thread(() -> {
            HttpsURLConnection connection = null;
            String result;
            try {
                connection = (HttpsURLConnection) URI.create(origin).resolve("/summary").toURL().openConnection();
                connection.setInstanceFollowRedirects(false);
                connection.setUseCaches(false);
                connection.setConnectTimeout(10000);
                connection.setReadTimeout(10000);
                connection.setRequestProperty("Authorization", "Bearer "+secret);
                if (connection.getResponseCode()!=200) throw new java.io.IOException();
                StringBuilder data = new StringBuilder();
                try (BufferedReader input = new BufferedReader(new InputStreamReader(connection.getInputStream(),"UTF-8"))) {
                    char[] chars = new char[4096];
                    int n;
                    while ((n=input.read(chars))!=-1) {
                        if (data.length()+n>1048576) throw new java.io.IOException();
                        data.append(chars,0,n);
                    }
                }
                JSONObject json = new JSONObject(data.toString());
                result = origin+"\nOpen incidents   "+json.getJSONObject("counts").optInt("Open")+
                    "\nOverdue   "+json.getInt("overdue")+"\nEvents waiting   "+json.getInt("pending");
            } catch (Exception failure) {
                result = "Check the server, certificate and key.";
            } finally { if (connection!=null) connection.disconnect(); }
            final String summary = result;
            runOnUiThread(() -> { if (ticket==generation) status.setText(summary); });
        }).start();
    }
}
