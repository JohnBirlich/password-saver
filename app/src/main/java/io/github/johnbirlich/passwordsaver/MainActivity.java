package io.github.johnbirlich.passwordsaver;

import android.app.Activity;
import android.app.Dialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.AtomicFile;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.*;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public class MainActivity extends Activity {
    private static final int TEXT = InputType.TYPE_CLASS_TEXT;
    private static final int SECRET = TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD;

    private static final int IMPORT = 1, EXPORT = 2;
    private static final int BACKGROUND = 0xFFF5F5F7, BORDER = 0xFFD2D2D7, DARK = 0xFF1D1D1F,
            GRAY = 0xFF6E6E73, BLUE = 0xFF007AFF, RED = 0xFFD70015;

    private AtomicFile file;
    private Vault vault;   // null while locked
    private final List<Dialog> dialogs = new ArrayList<>();
    private int pendingRequest; // file chosen while locked, handled after unlock
    private Uri pendingUri;
    private int session;   // changes on lock, so late background results are dropped

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        // Blocks screenshots and the preview in the recent apps list.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        file = new AtomicFile(new File(getFilesDir(), "vault.bin"));
        if (state != null) {
            pendingRequest = state.getInt("request");
            pendingUri = state.getParcelable("uri");
        }
        showLock();
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putInt("request", pendingRequest); // a file location only, never secrets
        state.putParcelable("uri", pendingUri);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (result != RESULT_OK || data == null || data.getData() == null) return;
        pendingRequest = request;
        pendingUri = data.getData();
        if (vault != null) runPending();
    }

    @Override
    protected void onStop() {
        super.onStop();
        session++;
        vault = null;
        closeDialogs();
        showLock();
    }

    private void showLock() {
        boolean isNew = !file.getBaseFile().exists();
        LinearLayout root = column();
        root.addView(trafficLights());
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.logo);
        LinearLayout.LayoutParams size = new LinearLayout.LayoutParams(dp(96), dp(96));
        size.gravity = Gravity.CENTER_HORIZONTAL;
        size.setMargins(0, dp(32), 0, dp(16));
        root.addView(logo, size);
        TextView title = title(isNew ? R.string.create_title : R.string.unlock_title);
        title.setGravity(Gravity.CENTER);
        root.addView(title);
        EditText password = field(R.string.master_password, SECRET);
        add(root, password);
        EditText repeat = field(R.string.repeat_password, SECRET);
        if (isNew) {
            add(root, repeat);
            add(root, label(getString(R.string.warning), 13, GRAY));
        }
        Button go = button(isNew ? R.string.create : R.string.unlock, BLUE, Color.WHITE);
        add(root, go);
        go.setOnClickListener(v -> {
            String value = password.getText().toString();
            if (isNew && value.length() < 8) {
                toast(R.string.too_short);
            } else if (isNew && !value.equals(repeat.getText().toString())) {
                toast(R.string.mismatch);
            } else {
                go.setEnabled(false);
                go.setText(R.string.working);
                unlock(value.toCharArray(), isNew);
            }
        });
        show(root);
    }

    /** Key derivation is slow on purpose, so it runs off the UI thread. */
    private void unlock(char[] password, boolean isNew) {
        int started = session;
        new Thread(() -> {
            Vault result = null;
            try {
                result = isNew ? Vault.create(password) : Vault.open(file.readFully(), password);
            } catch (Exception e) {
                // Reported below. Details are not logged.
            } finally {
                Arrays.fill(password, '\0');
            }
            Vault opened = result;
            runOnUiThread(() -> {
                if (started != session || isDestroyed()) return;
                vault = opened;
                if (opened != null && (!isNew || save())) {
                    showList();
                    runPending();
                } else {
                    vault = null;
                    if (!isNew) toast(R.string.wrong_password);
                    showLock();
                }
            });
        }).start();
    }

    private void showList() {
        LinearLayout root = column();
        root.addView(trafficLights());
        add(root, title(R.string.app_name));

        LinearLayout toolbar = new LinearLayout(this);
        Button addButton = button(R.string.add, BLUE, Color.WHITE);
        addButton.setOnClickListener(v -> edit(null));
        Button importButton = button(R.string.import_csv, Color.WHITE, BLUE);
        importButton.setOnClickListener(v -> confirm(R.string.import_hint, R.string.continue_button, () -> pickFile(IMPORT)));
        Button exportButton = button(R.string.export_csv, Color.WHITE, BLUE);
        exportButton.setOnClickListener(v -> confirm(R.string.export_warning, R.string.continue_button, () -> pickFile(EXPORT)));
        Button lock = button(R.string.lock, Color.WHITE, BLUE);
        lock.setOnClickListener(v -> {
            session++;
            vault = null;
            showLock();
        });
        toolbar.setOrientation(LinearLayout.VERTICAL);
        add(toolbar, addButton);
        LinearLayout actions = new LinearLayout(this);
        for (Button b : new Button[] {importButton, exportButton, lock}) {
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1);
            p.setMargins(dp(2), 0, dp(2), 0);
            b.setTextSize(13);
            actions.addView(b, p);
        }
        add(toolbar, actions);
        root.addView(toolbar);

        EditText search = field(R.string.search, TEXT);
        add(root, search);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        add(root, list);
        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            public void onTextChanged(CharSequence s, int start, int before, int count) {}
            public void afterTextChanged(Editable s) {
                fill(list, s.toString());
            }
        });
        fill(list, "");
        show(root);
    }

    private void fill(LinearLayout list, String query) {
        list.removeAllViews();
        if (vault == null) return;
        String wanted = query.trim().toLowerCase(Locale.ROOT);
        for (Vault.Entry entry : vault.entries) {
            String haystack = (entry.name + "\n" + entry.login + "\n" + entry.url).toLowerCase(Locale.ROOT);
            if (!haystack.contains(wanted)) continue;
            TextView row = label(entry.login.isEmpty() ? entry.name : entry.name + "\n" + entry.login, 16, DARK);
            row.setBackground(rounded(Color.WHITE, BORDER));
            row.setPadding(dp(16), dp(12), dp(16), dp(12));
            row.setOnClickListener(v -> edit(entry));
            add(list, row);
        }
        if (list.getChildCount() == 0) {
            add(list, label(getString(vault.entries.isEmpty() ? R.string.empty : R.string.nothing_found), 15, GRAY));
        }
    }

    private void edit(Vault.Entry entry) {
        LinearLayout form = column();
        form.addView(trafficLights());
        EditText name = field(R.string.name, TEXT);
        EditText url = field(R.string.url, TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        EditText login = field(R.string.login, TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        EditText password = field(R.string.password, SECRET);
        EditText note = field(R.string.note, TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        if (entry != null) {
            name.setText(entry.name);
            url.setText(entry.url);
            login.setText(entry.login);
            password.setText(entry.password);
            note.setText(entry.note);
        }
        for (EditText f : new EditText[] {name, url, login, password, note}) add(form, f);
        Button reveal = button(R.string.show, Color.WHITE, BLUE);
        reveal.setOnClickListener(v -> password.setInputType(password.getInputType() == SECRET
                ? TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD : SECRET));
        add(form, reveal);
        Button generate = button(R.string.generate, Color.WHITE, BLUE);
        generate.setOnClickListener(v -> password.setText(Vault.generatePassword(20)));
        add(form, generate);
        Dialog editor = sheet(form);
        if (entry != null) {
            Button copy = button(R.string.copy, Color.WHITE, BLUE);
            copy.setOnClickListener(v -> copy(password.getText().toString()));
            add(form, copy);
        }
        Button save = button(R.string.save, BLUE, Color.WHITE);
        add(form, save);
        if (entry != null) {
            Button delete = button(R.string.delete, Color.WHITE, RED);
            delete.setOnClickListener(v -> confirm(R.string.delete_confirm, R.string.delete, () -> {
                int index = vault.entries.indexOf(entry);
                if (index < 0) return;
                vault.entries.remove(index);
                if (!save()) vault.entries.add(index, entry);
                editor.dismiss();
                showList();
            }));
            add(form, delete);
        }
        Button cancel = button(R.string.cancel, Color.WHITE, DARK);
        cancel.setOnClickListener(v -> editor.dismiss());
        add(form, cancel);
        save.setOnClickListener(v -> {
            String newName = name.getText().toString().trim();
            if (newName.isEmpty()) {
                toast(R.string.name_required);
                return;
            }
            Vault.Entry updated = new Vault.Entry(newName, login.getText().toString(),
                    password.getText().toString(), url.getText().toString().trim(), note.getText().toString());
            int index = vault.entries.indexOf(entry);
            if (index < 0) vault.entries.add(updated);
            else vault.entries.set(index, updated);
            if (save()) {
                editor.dismiss();
                showList();
            } else if (index < 0) {
                vault.entries.remove(updated);
            } else {
                vault.entries.set(index, entry);
            }
        });
        open(editor);
    }

    private void confirm(int message, int action, Runnable onYes) {
        LinearLayout box = column();
        add(box, label(getString(message), 16, DARK));
        Dialog confirmation = sheet(box);
        Button yes = button(action, action == R.string.delete ? RED : BLUE, Color.WHITE);
        yes.setOnClickListener(v -> {
            confirmation.dismiss();
            if (vault != null) onYes.run();
        });
        add(box, yes);
        Button no = button(R.string.cancel, Color.WHITE, DARK);
        no.setOnClickListener(v -> confirmation.dismiss());
        add(box, no);
        open(confirmation);
    }

    private void pickFile(int request) {
        Intent intent = new Intent(request == IMPORT ? Intent.ACTION_OPEN_DOCUMENT : Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        // CSV files are reported under many MIME types, so allow any when importing.
        intent.setType(request == IMPORT ? "*/*" : "text/csv");
        if (request == EXPORT) intent.putExtra(Intent.EXTRA_TITLE, "passwords.csv");
        try {
            startActivityForResult(intent, request);
        } catch (ActivityNotFoundException e) {
            toast(request == IMPORT ? R.string.import_failed : R.string.export_failed);
        }
    }

    private void runPending() {
        Uri uri = pendingUri;
        int request = pendingRequest;
        pendingUri = null;
        pendingRequest = 0;
        if (uri == null || vault == null) return;
        if (request == IMPORT) importFrom(uri);
        else if (request == EXPORT) exportTo(uri);
    }

    private void importFrom(Uri uri) {
        int before = vault.entries.size();
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            for (int n; (n = in.read(buffer)) > 0; ) {
                bytes.write(buffer, 0, n);
                if (bytes.size() > 5_000_000) throw new IOException("Too large");
            }
            String text = StandardCharsets.UTF_8.newDecoder()
                    .decode(ByteBuffer.wrap(bytes.toByteArray())).toString();
            Csv.Result result = Csv.merge(vault.entries, text);
            if (!save()) throw new IOException("Not saved");
            showList();
            Toast.makeText(this, getString(R.string.imported, result.added, result.skipped), Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            while (vault.entries.size() > before) vault.entries.remove(vault.entries.size() - 1);
            toast(R.string.import_failed);
        }
    }

    private void exportTo(Uri uri) {
        try (OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
            out.write(Csv.write(vault.entries).getBytes(StandardCharsets.UTF_8));
            toast(R.string.exported);
        } catch (Exception e) {
            toast(R.string.export_failed);
        }
    }

    private Dialog sheet(LinearLayout content) {
        Dialog next = new Dialog(this);
        next.requestWindowFeature(Window.FEATURE_NO_TITLE);
        ScrollView scroll = new ScrollView(this);
        content.setBackground(rounded(BACKGROUND, BORDER));
        scroll.addView(content);
        next.setContentView(scroll);
        next.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        return next;
    }

    private void open(Dialog next) {
        dialogs.add(next);
        next.setOnDismissListener(d -> dialogs.remove(next));
        next.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        next.show();
        next.getWindow().setLayout(getResources().getDisplayMetrics().widthPixels - dp(24),
                WindowManager.LayoutParams.WRAP_CONTENT);
    }

    private void closeDialogs() {
        for (Dialog d : new ArrayList<>(dialogs)) d.dismiss();
        dialogs.clear();
    }

    private boolean save() {
        FileOutputStream out = null;
        try {
            byte[] data = vault.seal();
            out = file.startWrite();
            out.write(data);
            file.finishWrite(out);
            return true;
        } catch (IOException | java.security.GeneralSecurityException e) {
            if (out != null) file.failWrite(out);
            toast(R.string.save_failed);
            return false;
        }
    }

    private void copy(String text) {
        ClipData clip = ClipData.newPlainText("password", text);
        if (Build.VERSION.SDK_INT >= 24) {
            PersistableBundle extras = new PersistableBundle();
            // Hides the value in the clipboard preview on Android 13+.
            extras.putBoolean(Build.VERSION.SDK_INT >= 33
                    ? ClipDescription.EXTRA_IS_SENSITIVE : "android.content.extra.IS_SENSITIVE", true);
            clip.getDescription().setExtras(extras);
        }
        getSystemService(ClipboardManager.class).setPrimaryClip(clip);
        toast(R.string.copied);
    }

    private void show(LinearLayout content) {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BACKGROUND);
        scroll.setFillViewport(true);
        scroll.addView(content);
        // Keeps content clear of the system bars and keyboard (required on Android 15).
        scroll.setOnApplyWindowInsetsListener((View v, WindowInsets insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        setContentView(scroll);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable rounded(int fill, int stroke) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(fill);
        shape.setCornerRadius(dp(10));
        shape.setStroke(dp(1), stroke);
        return shape;
    }

    private void add(LinearLayout parent, View child) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        p.setMargins(0, dp(5), 0, dp(5));
        parent.addView(child, p);
    }

    /** Decorative window dots in the desktop style. */
    private View trafficLights() {
        LinearLayout dots = new LinearLayout(this);
        for (int color : new int[] {0xFFFF5F57, 0xFFFEBC2E, 0xFF28C840}) {
            View dot = new View(this);
            GradientDrawable circle = new GradientDrawable();
            circle.setShape(GradientDrawable.OVAL);
            circle.setColor(color);
            dot.setBackground(circle);
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(dp(12), dp(12));
            p.setMargins(0, 0, dp(8), dp(8));
            dots.addView(dot, p);
        }
        return dots;
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(20), dp(20), dp(20), dp(20));
        return layout;
    }

    private TextView title(int text) {
        TextView view = label(getString(text), 24, DARK);
        view.setTypeface(Typeface.DEFAULT_BOLD);
        return view;
    }

    private TextView label(String text, int size, int color) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(size);
        view.setTextColor(color);
        return view;
    }

    private EditText field(int hint, int type) {
        EditText view = new EditText(this);
        view.setHint(hint);
        view.setInputType(type);
        view.setTextSize(16);
        view.setTextColor(DARK);
        view.setHintTextColor(GRAY);
        view.setBackground(rounded(Color.WHITE, BORDER));
        view.setPadding(dp(14), dp(12), dp(14), dp(12));
        view.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        return view;
    }

    private Button button(int text, int fill, int textColor) {
        Button view = new Button(this);
        view.setText(text);
        view.setAllCaps(false);
        view.setTextSize(15);
        view.setTextColor(textColor);
        view.setBackground(rounded(fill, fill == Color.WHITE ? BORDER : fill));
        view.setStateListAnimator(null);
        view.setMinHeight(dp(48));
        return view;
    }

    private void toast(int text) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show();
    }
}
