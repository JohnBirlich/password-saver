package io.github.johnbirlich.passwordsaver;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.os.Build;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.text.InputType;
import android.util.AtomicFile;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.*;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Arrays;

public class MainActivity extends Activity {
    private static final int TEXT = InputType.TYPE_CLASS_TEXT;
    private static final int SECRET = TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD;

    private AtomicFile file;
    private Vault vault;   // null while locked
    private Dialog dialog;
    private int session;   // changes on lock, so late background results are dropped

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        // Blocks screenshots and the preview in the recent apps list.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        file = new AtomicFile(new File(getFilesDir(), "vault.bin"));
        showLock();
    }

    @Override
    protected void onStop() {
        super.onStop();
        session++;
        vault = null;
        if (dialog != null) dialog.dismiss();
        showLock();
    }

    private void showLock() {
        boolean isNew = !file.getBaseFile().exists();
        LinearLayout root = column();
        root.addView(title(isNew ? R.string.create_title : R.string.unlock_title));
        EditText password = field(R.string.master_password, SECRET);
        root.addView(password);
        EditText repeat = field(R.string.repeat_password, SECRET);
        if (isNew) {
            root.addView(repeat);
            root.addView(label(getString(R.string.warning)));
        }
        Button go = button(isNew ? R.string.create : R.string.unlock);
        root.addView(go);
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
        Button add = button(R.string.add);
        add.setOnClickListener(v -> edit(null));
        root.addView(add);
        Button lock = button(R.string.lock);
        lock.setOnClickListener(v -> {
            session++;
            vault = null;
            showLock();
        });
        root.addView(lock);
        if (vault.entries.isEmpty()) root.addView(label(getString(R.string.empty)));
        for (Vault.Entry entry : vault.entries) {
            Button row = new Button(this);
            row.setAllCaps(false);
            row.setText(entry.login.isEmpty() ? entry.name : entry.name + "\n" + entry.login);
            row.setOnClickListener(v -> edit(entry));
            root.addView(row);
        }
        show(root);
    }

    private void edit(Vault.Entry entry) {
        LinearLayout form = column();
        EditText name = field(R.string.name, TEXT);
        EditText login = field(R.string.login, TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        EditText password = field(R.string.password, SECRET);
        if (entry != null) {
            name.setText(entry.name);
            login.setText(entry.login);
            password.setText(entry.password);
        }
        form.addView(name);
        form.addView(login);
        form.addView(password);
        Button generate = button(R.string.generate);
        generate.setOnClickListener(v -> password.setText(Vault.generatePassword(20)));
        form.addView(generate);
        if (entry != null) {
            Button copy = button(R.string.copy);
            copy.setOnClickListener(v -> copy(password.getText().toString()));
            form.addView(copy);
            Button delete = button(R.string.delete);
            delete.setOnClickListener(v -> confirmDelete(entry));
            form.addView(delete);
        }
        ScrollView scroll = new ScrollView(this);
        scroll.addView(form);
        AlertDialog editor = new AlertDialog.Builder(this)
                .setView(scroll)
                .setPositiveButton(R.string.save, null)
                .setNegativeButton(R.string.cancel, null)
                .create();
        open(editor);
        // Set after show() so an empty name does not close the dialog.
        editor.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String newName = name.getText().toString().trim();
            if (newName.isEmpty()) {
                toast(R.string.name_required);
                return;
            }
            Vault.Entry updated = new Vault.Entry(newName,
                    login.getText().toString(), password.getText().toString());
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
    }

    private void confirmDelete(Vault.Entry entry) {
        Dialog editor = dialog;
        open(new AlertDialog.Builder(this)
                .setMessage(R.string.delete_confirm)
                .setPositiveButton(R.string.delete, (d, w) -> {
                    int index = vault.entries.indexOf(entry);
                    vault.entries.remove(index);
                    if (!save()) vault.entries.add(index, entry);
                    editor.dismiss();
                    showList();
                })
                .setNegativeButton(R.string.cancel, null)
                .create());
        // If the app locks now, close the editor underneath as well.
        dialog.setOnDismissListener(d -> {
            if (vault == null) editor.dismiss();
        });
    }

    private void open(Dialog next) {
        dialog = next;
        next.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        next.show();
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
        scroll.addView(content);
        // Keeps content clear of the system bars and keyboard (required on Android 15).
        scroll.setOnApplyWindowInsetsListener((View v, WindowInsets insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        setContentView(scroll);
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(20 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad, pad, pad, pad);
        return layout;
    }

    private TextView title(int text) {
        TextView view = label(getString(text));
        view.setTextSize(22);
        return view;
    }

    private TextView label(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        return view;
    }

    private EditText field(int hint, int type) {
        EditText view = new EditText(this);
        view.setHint(hint);
        view.setInputType(type);
        view.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        return view;
    }

    private Button button(int text) {
        Button view = new Button(this);
        view.setText(text);
        return view;
    }

    private void toast(int text) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show();
    }
}
