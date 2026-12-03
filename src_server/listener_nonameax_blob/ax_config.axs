/// NoNameAx Blob Storage Listener

function ListenerUI(mode_create)
{
    let spacer1 = form.create_vspacer();

    // ========= [ Azure credentials ] =========

    let labelAccount = form.create_label("Storage Account:");
    let textAccount  = form.create_textline("");
    textAccount.setPlaceholder("mystorageaccount");
    textAccount.setEnabled(mode_create);

    let labelAccessKey = form.create_label("Access Key:");
    let textAccessKey  = form.create_textline("");
    textAccessKey.setPlaceholder("Base64 storage access key (recommended)");

    let labelContainer = form.create_label("Container:");
    let textContainer  = form.create_textline("sync-data");
    textContainer.setEnabled(mode_create);

    let labelSAS = form.create_label("SAS Token (manual):");
    let textSAS  = form.create_textmulti("");
    textSAS.setPlaceholder("sv=2020-10-02&ss=b&srt=co&sp=rwdlac&se=...");

    let labelSASExpiry = form.create_label("SAS Expiry (days):");
    let spinSASExpiry  = form.create_spin();
    spinSASExpiry.setRange(1, 365);
    spinSASExpiry.setValue(90);

    // ========= [ Encryption ] =========

    let labelEncryptKey = form.create_label("Encryption Key:");
    let textlineEncryptKey = form.create_textline(ax.random_string(32, "hex"));
    textlineEncryptKey.setEnabled(mode_create);
    let btnKey = form.create_button("Generate");
    btnKey.setEnabled(mode_create);
    form.connect(btnKey, "clicked", function() {
        textlineEncryptKey.setText(ax.random_string(32, "hex"));
    });

    // ========= [ Poll config ] =========

    let labelPollInterval = form.create_label("Beacon Poll (ms):");
    let spinPollInterval  = form.create_spin();
    spinPollInterval.setRange(500, 300000);
    spinPollInterval.setValue(3000);

    let labelPollAttempts = form.create_label("Beacon Poll Attempts:");
    let spinPollAttempts  = form.create_spin();
    spinPollAttempts.setRange(1, 100);
    spinPollAttempts.setValue(15);

    let labelStaleTTL = form.create_label("Stale TTL (min):");
    let spinStaleTTL  = form.create_spin();
    spinStaleTTL.setRange(1, 1440);
    spinStaleTTL.setValue(10);

    let spacer2 = form.create_vspacer();

    // ========= [ Layout ] =========

    let layout = form.create_gridlayout();
    layout.addWidget(spacer1,              0, 0, 1, 3);
    layout.addWidget(labelAccount,         1, 0);
    layout.addWidget(textAccount,          1, 1, 1, 2);
    layout.addWidget(labelAccessKey,       2, 0);
    layout.addWidget(textAccessKey,        2, 1, 1, 2);
    layout.addWidget(labelContainer,       3, 0);
    layout.addWidget(textContainer,        3, 1, 1, 2);
    layout.addWidget(labelSAS,             4, 0);
    layout.addWidget(textSAS,              4, 1, 1, 2);
    layout.addWidget(labelSASExpiry,       5, 0);
    layout.addWidget(spinSASExpiry,        5, 1, 1, 2);
    layout.addWidget(labelEncryptKey,      6, 0);
    layout.addWidget(textlineEncryptKey,   6, 1);
    layout.addWidget(btnKey,               6, 2);
    layout.addWidget(labelPollInterval,    7, 0);
    layout.addWidget(spinPollInterval,     7, 1, 1, 2);
    layout.addWidget(labelPollAttempts,    8, 0);
    layout.addWidget(spinPollAttempts,     8, 1, 1, 2);
    layout.addWidget(labelStaleTTL,        9, 0);
    layout.addWidget(spinStaleTTL,         9, 1, 1, 2);
    layout.addWidget(spacer2,             10, 0, 1, 3);

    // ========= [ Container ] =========

    let container = form.create_container();
    container.put("storage_account", textAccount);
    container.put("access_key",      textAccessKey);
    container.put("container_name",  textContainer);
    container.put("sas_token",       textSAS);
    container.put("sas_expiry_days", spinSASExpiry);
    container.put("encrypt_key",     textlineEncryptKey);
    container.put("poll_interval",   spinPollInterval);
    container.put("poll_attempts",   spinPollAttempts);
    container.put("stale_ttl_min",   spinStaleTTL);

    let panel = form.create_panel();
    panel.setLayout(layout);

    return {
        ui_panel: panel,
        ui_container: container,
        ui_height: 480,
        ui_width: 550
    };
}
