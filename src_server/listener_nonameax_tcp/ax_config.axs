/// NoNameAx TCP Listener

function ListenerUI(mode_create)
{
    let spacer1 = form.create_vspacer();

    let labelBindHost = form.create_label("Bind Host:");
    let textlineBindHost = form.create_textline("0.0.0.0");
    if (!mode_create) {
        textlineBindHost.setReadOnly(true);
    }

    let labelPort = form.create_label("Port:");
    let textlinePort = form.create_textline("7443");
    if (!mode_create) {
        textlinePort.setReadOnly(true);
    }

    let labelEncryptKey = form.create_label("Encryption key:");
    let textlineEncryptKey = form.create_textline(ax.random_string(32, "hex"));
    textlineEncryptKey.setEnabled(mode_create);
    let buttonEncryptKey = form.create_button("Generate");
    buttonEncryptKey.setEnabled(mode_create);

    let spacer2 = form.create_vspacer();

    form.connect(buttonEncryptKey, "clicked", function() {
        textlineEncryptKey.setText(ax.random_string(32, "hex"));
    });

    let layout = form.create_gridlayout();
    layout.addWidget(spacer1,            0, 0, 1, 3);
    layout.addWidget(labelBindHost,      1, 0, 1, 1);
    layout.addWidget(textlineBindHost,   1, 1, 1, 2);
    layout.addWidget(labelPort,          2, 0, 1, 1);
    layout.addWidget(textlinePort,       2, 1, 1, 2);
    layout.addWidget(labelEncryptKey,    3, 0, 1, 1);
    layout.addWidget(textlineEncryptKey, 3, 1, 1, 1);
    layout.addWidget(buttonEncryptKey,   3, 2, 1, 1);
    layout.addWidget(spacer2,            4, 0, 1, 3);

    let container = form.create_container();
    container.put("bind_host", textlineBindHost);
    container.put("port", textlinePort);
    container.put("encrypt_key", textlineEncryptKey);

    let panel = form.create_panel();
    panel.setLayout(layout);

    return {
        ui_panel: panel,
        ui_container: container,
        ui_height: 650,
        ui_width: 650
    };
}
