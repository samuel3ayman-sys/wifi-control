package com.routercontrol.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Talks to the router's own admin pages over plain HTTP, using Android's real
 * network stack instead of the WebView. It keeps one cookie per router address
 * and sends it back automatically, so the JavaScript side never has to manage
 * cookies or redirects itself. Nothing here reaches outside the IP address the
 * app is told to use.
 */
@CapacitorPlugin(name = "RouterHttp")
public class RouterHttpPlugin extends Plugin {

    private static final String PREFS = "router_http_store";
    private static final int MAX_REDIRECTS = 5;
    private static final int CONNECT_TIMEOUT_MS = 15000;
    private static final int READ_TIMEOUT_MS = 20000;

    private SharedPreferences prefs() {
        return getContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static String hostKey(String url) {
        try {
            URL u = new URL(url);
            return u.getProtocol() + "://" + u.getHost() + (u.getPort() > -1 ? ":" + u.getPort() : "");
        } catch (Exception e) {
            return url;
        }
    }

    // ---------- cookies (always kept, so a session survives app restarts) ----------

    private String getCookie(String host) {
        return prefs().getString("cookie:" + host, "");
    }

    private void setCookie(String host, String cookie) {
        prefs().edit().putString("cookie:" + host, cookie).apply();
    }

    @PluginMethod
    public void clearSession(PluginCall call) {
        String host = hostKey(call.getString("url", ""));
        prefs().edit().remove("cookie:" + host).apply();
        call.resolve();
    }

    // ---------- credentials (only stored if the person turns "stay signed in" on) ----------
    // Plain app-private storage, not encrypted. Any other app on a non-rooted phone
    // cannot read it, but it is not protected against a rooted device or physical
    // extraction of the phone's storage.

    @PluginMethod
    public void saveCredentials(PluginCall call) {
        String host = hostKey(call.getString("url", ""));
        SharedPreferences.Editor e = prefs().edit();
        e.putString("cred_user:" + host, nullToEmpty(call.getString("username")));
        e.putString("cred_pass:" + host, Base64.encodeToString(
                nullToEmpty(call.getString("password")).getBytes(), Base64.NO_WRAP));
        e.apply();
        call.resolve();
    }

    @PluginMethod
    public void loadCredentials(PluginCall call) {
        String host = hostKey(call.getString("url", ""));
        String user = prefs().getString("cred_user:" + host, "");
        String passB64 = prefs().getString("cred_pass:" + host, "");
        String pass = passB64.isEmpty() ? "" : new String(Base64.decode(passB64, Base64.NO_WRAP));
        JSObject r = new JSObject();
        r.put("username", user);
        r.put("password", pass);
        r.put("hasCredentials", !user.isEmpty());
        call.resolve(r);
    }

    @PluginMethod
    public void clearCredentials(PluginCall call) {
        String host = hostKey(call.getString("url", ""));
        prefs().edit().remove("cred_user:" + host).remove("cred_pass:" + host).apply();
        call.resolve();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    // ---------- the actual HTTP request ----------

    @PluginMethod
    public void request(PluginCall call) {
        String urlStr = call.getString("url");
        String method = call.getString("method", "GET");
        if (urlStr == null) {
            call.reject("No url given.");
            return;
        }
        JSObject data = call.getObject("data", null);
        JSObject extraHeaders = call.getObject("headers", null);
        String host = hostKey(urlStr);

        try {
            String currentUrl = urlStr;
            String currentMethod = method;
            JSObject currentData = data;
            HttpURLConnection conn = null;
            int status = -1;
            String body = "";
            Map<String, List<String>> respHeaders = null;

            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                conn = (HttpURLConnection) new URL(currentUrl).openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
                conn.setReadTimeout(READ_TIMEOUT_MS);
                conn.setRequestMethod(currentMethod);
                conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Android; RouterControl)");
                conn.setRequestProperty("Referer", host + "/");
                String cookie = getCookie(host);
                if (!cookie.isEmpty()) conn.setRequestProperty("Cookie", cookie);
                if (extraHeaders != null) {
                    Iterator<String> it = extraHeaders.keys();
                    while (it.hasNext()) {
                        String k = it.next();
                        if (!"Cookie".equalsIgnoreCase(k)) {
                            conn.setRequestProperty(k, extraHeaders.getString(k));
                        }
                    }
                }

                byte[] payload = null;
                if ("POST".equalsIgnoreCase(currentMethod) && currentData != null) {
                    payload = formEncode(currentData).getBytes("UTF-8");
                    conn.setDoOutput(true);
                    conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
                    conn.setFixedLengthStreamingMode(payload.length);
                }

                conn.connect();
                if (payload != null) {
                    OutputStream os = conn.getOutputStream();
                    os.write(payload);
                    os.flush();
                    os.close();
                }

                status = conn.getResponseCode();
                respHeaders = conn.getHeaderFields();
                mergeSetCookies(host, respHeaders);

                if (status >= 300 && status < 400) {
                    String location = conn.getHeaderField("Location");
                    conn.disconnect();
                    if (location == null) break;
                    currentUrl = new URL(new URL(currentUrl), location).toString();
                    currentMethod = "GET";   // browsers redirect POST results as GET
                    currentData = null;
                    continue;
                }

                InputStream is = (status >= 200 && status < 400) ? conn.getInputStream() : conn.getErrorStream();
                body = readAll(is);
                conn.disconnect();
                break;
            }

            JSObject result = new JSObject();
            result.put("status", status);
            result.put("url", currentUrl);
            result.put("body", body);
            JSObject headersOut = new JSObject();
            if (respHeaders != null) {
                for (Map.Entry<String, List<String>> e : respHeaders.entrySet()) {
                    if (e.getKey() == null || e.getValue() == null || e.getValue().isEmpty()) continue;
                    headersOut.put(e.getKey(), e.getValue().get(0));
                }
            }
            result.put("headers", headersOut);
            call.resolve(result);

        } catch (Exception e) {
            JSObject result = new JSObject();
            result.put("status", 0);
            result.put("url", urlStr);
            result.put("body", "");
            result.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
            call.resolve(result);
        }
    }

    private void mergeSetCookies(String host, Map<String, List<String>> headers) {
        if (headers == null) return;
        List<String> setCookies = null;
        for (Map.Entry<String, List<String>> e : headers.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase("Set-Cookie")) {
                setCookies = e.getValue();
                break;
            }
        }
        if (setCookies == null || setCookies.isEmpty()) return;
        Map<String, String> jar = new TreeMap<>();
        String existing = getCookie(host);
        for (String part : existing.split(";\\s*")) {
            int i = part.indexOf('=');
            if (i > 0) jar.put(part.substring(0, i), part.substring(i + 1));
        }
        for (String sc : setCookies) {
            String pair = sc.split(";", 2)[0];
            int i = pair.indexOf('=');
            if (i > 0) jar.put(pair.substring(0, i).trim(), pair.substring(i + 1).trim());
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : jar.entrySet()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        setCookie(host, sb.toString());
    }

    private static String formEncode(JSObject data) throws Exception {
        StringBuilder sb = new StringBuilder();
        Iterator<String> it = data.keys();
        while (it.hasNext()) {
            String k = it.next();
            Object v = data.opt(k);
            if (sb.length() > 0) sb.append('&');
            sb.append(URLEncoder.encode(k, "UTF-8")).append('=')
              .append(URLEncoder.encode(v == null ? "" : String.valueOf(v), "UTF-8"));
        }
        return sb.toString();
    }

    private static String readAll(InputStream is) throws Exception {
        if (is == null) return "";
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        is.close();
        // ISO-8859-1 keeps every byte as-is; the page's own \xNN escapes are handled in JavaScript.
        return new String(bos.toByteArray(), "ISO-8859-1");
    }
}
