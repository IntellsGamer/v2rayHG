package com.v2ray.ang.ui

import android.os.Bundle
import android.text.InputType
import android.text.TextUtils
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.ArrayAdapter
import android.widget.AutoCompleteTextView
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.widget.SwitchCompat
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.toast
import com.v2ray.ang.extension.toastSuccess
import com.v2ray.ang.handler.AngConfigManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsChangeManager
import com.v2ray.ang.util.Utils

/**
 * Generic editor for every sing-box profile type, and for MASQUE.
 *
 * The form renders from [SingBoxFieldSpecs] for the profile type: remarks,
 * address and port follow the same layout as the other server editors, and
 * each protocol-specific field becomes a label with an edit text, a switch
 * or an editable dropdown, matching the widgets those editors use. The type
 * arrives as the "createConfigType" intent extra for both manual creation
 * and editing; an existing profile's stored type wins over the extra.
 */
class ServerSingBoxActivity : BaseActivity() {

    private val editGuid by lazy { intent.getStringExtra("guid").orEmpty() }
    private val isRunning by lazy {
        intent.getBooleanExtra("isRunning", false)
                && editGuid.isNotEmpty()
                && editGuid == MmkvManager.getSelectServer()
    }
    private val createConfigType by lazy {
        EConfigType.fromInt(intent.getIntExtra("createConfigType", EConfigType.TUIC.value))
            ?.takeIf { it.isSingBoxType() || it == EConfigType.MASQUE }
            ?: EConfigType.TUIC
    }
    private val subscriptionId by lazy {
        intent.getStringExtra("subscriptionId")
    }

    private val etRemarks: EditText by lazy { findViewById(R.id.et_remarks) }
    private val layAddress: LinearLayout by lazy { findViewById(R.id.lay_address) }
    private val tvAddress: TextView by lazy { findViewById(R.id.tv_address) }
    private val etAddress: EditText by lazy { findViewById(R.id.et_address) }
    private val layPort: LinearLayout by lazy { findViewById(R.id.lay_port) }
    private val etPort: EditText by lazy { findViewById(R.id.et_port) }
    private val fieldsContainer: LinearLayout by lazy { findViewById(R.id.layout_singbox_fields) }

    /** Readers for the generated fields, keyed by spec key. */
    private val fieldReaders = mutableMapOf<String, () -> String>()

    private lateinit var configType: EConfigType

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val config = MmkvManager.decodeServerConfig(editGuid)
        configType = config?.configType
            ?.takeIf { it.isSingBoxType() || it == EConfigType.MASQUE }
            ?: createConfigType

        setContentViewWithToolbar(
            R.layout.activity_server_singbox,
            showHomeAsUp = true,
            title = configType.toString(),
        )

        layAddress.visibility =
            if (SingBoxFieldSpecs.showsAddress(configType)) View.VISIBLE else View.GONE
        layPort.visibility =
            if (SingBoxFieldSpecs.showsPort(configType)) View.VISIBLE else View.GONE
        if (configType in SingBoxFieldSpecs.DNS_TUNNEL_TYPES) {
            tvAddress.text = getString(R.string.sb_tunnel_domain)
        }

        val profile = config ?: ProfileItem.create(configType).apply {
            serverPort = SingBoxFieldSpecs.defaultPort(configType).toString()
        }
        bindingServer(profile)
    }

    private fun bindingServer(config: ProfileItem) {
        etRemarks.text = Utils.getEditable(config.remarks)
        etAddress.text = Utils.getEditable(config.server.orEmpty())
        etPort.text = Utils.getEditable(
            config.serverPort ?: SingBoxFieldSpecs.defaultPort(configType).toString()
        )

        val values = SingBoxFieldSpecs.loadValues(config)
        SingBoxFieldSpecs.specsFor(configType).forEach { spec ->
            addField(spec, values[spec.key].orEmpty())
        }
    }

    private fun addField(spec: SingBoxFieldSpecs.Spec, value: String) {
        val marginTop = resources.getDimensionPixelSize(R.dimen.padding_spacing_dp16)
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = marginTop }
        }

        when (spec.kind) {
            SingBoxFieldSpecs.Kind.SWITCH -> {
                val switch = SwitchCompat(this).apply {
                    text = getString(spec.labelRes)
                    isChecked = value.equals("true", ignoreCase = true)
                }
                container.addView(switch)
                fieldReaders[spec.key] = { switch.isChecked.toString() }
            }

            SingBoxFieldSpecs.Kind.DROPDOWN -> {
                container.addView(fieldLabel(spec))
                val input = AutoCompleteTextView(this).apply {
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    )
                    inputType = InputType.TYPE_CLASS_TEXT
                    threshold = 0
                    setAdapter(
                        ArrayAdapter(
                            this@ServerSingBoxActivity,
                            android.R.layout.simple_dropdown_item_1line,
                            spec.options,
                        )
                    )
                    setText(value, false)
                    setOnClickListener { showDropDown() }
                    setOnFocusChangeListener { _, hasFocus ->
                        if (hasFocus) showDropDown()
                    }
                }
                container.addView(input)
                fieldReaders[spec.key] = { input.text.toString().trim() }
            }

            else -> {
                container.addView(fieldLabel(spec))
                val input = EditText(this).apply {
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    )
                    inputType = when (spec.kind) {
                        SingBoxFieldSpecs.Kind.NUMBER ->
                            InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_SIGNED
                        SingBoxFieldSpecs.Kind.DECIMAL ->
                            InputType.TYPE_CLASS_NUMBER or
                                    InputType.TYPE_NUMBER_FLAG_SIGNED or
                                    InputType.TYPE_NUMBER_FLAG_DECIMAL
                        SingBoxFieldSpecs.Kind.MULTILINE ->
                            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
                        else -> InputType.TYPE_CLASS_TEXT
                    }
                    if (spec.kind == SingBoxFieldSpecs.Kind.MULTILINE) {
                        minLines = 3
                        maxLines = 10
                    }
                    text = Utils.getEditable(value)
                }
                container.addView(input)
                fieldReaders[spec.key] = { input.text.toString().trim() }
            }
        }

        fieldsContainer.addView(container)
    }

    private fun fieldLabel(spec: SingBoxFieldSpecs.Spec): TextView = TextView(this).apply {
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        )
        text = getString(spec.labelRes)
    }

    private fun saveServer(): Boolean {
        if (TextUtils.isEmpty(etRemarks.text.toString())) {
            toast(R.string.server_lab_remarks)
            return false
        }

        val values = fieldReaders.mapValues { (_, read) -> read() }
        if (SingBoxFieldSpecs.addressRequired(configType) &&
            TextUtils.isEmpty(etAddress.text.toString())
        ) {
            toast(
                if (configType in SingBoxFieldSpecs.DNS_TUNNEL_TYPES) {
                    R.string.sb_tunnel_domain
                } else {
                    R.string.server_lab_address
                }
            )
            return false
        }
        if (invalidPort(values)) {
            toast(R.string.server_lab_port)
            return false
        }

        val existing = MmkvManager.decodeServerConfig(editGuid)
        val config = (existing ?: ProfileItem.create(configType)).copy(
            remarks = etRemarks.text.toString().trim(),
            server = etAddress.text.toString().trim(),
            serverPort = etPort.text.toString().trim(),
        )
        val applied = SingBoxFieldSpecs.applyValues(config, values)

        SingBoxFieldSpecs.validate(applied)?.let { labelRes ->
            toast(labelRes)
            return false
        }

        applied.description = AngConfigManager.generateDescription(applied)
        if (applied.subscriptionId.isEmpty() && !subscriptionId.isNullOrEmpty()) {
            applied.subscriptionId = subscriptionId.orEmpty()
        }
        MmkvManager.encodeServerConfig(editGuid, applied)
        if (isRunning) {
            SettingsChangeManager.makeRestartService()
        }
        toastSuccess(R.string.toast_success)
        finish()
        return true
    }

    private fun invalidPort(values: Map<String, String>): Boolean {
        val port = etPort.text.toString().trim()
        val parsed = port.toIntOrNull()
        return if (SingBoxFieldSpecs.portRequired(configType, values)) {
            parsed == null || parsed !in 1..65535
        } else {
            // Optional ports may be blank or zero, never out of range.
            port.isNotEmpty() && (parsed == null || parsed !in 0..65535)
        }
    }

    private fun deleteServer(): Boolean {
        if (editGuid.isNotEmpty()) {
            if (editGuid != MmkvManager.getSelectServer()) {
                if (MmkvManager.decodeSettingsBool(AppConfig.PREF_CONFIRM_REMOVE)) {
                    AlertDialog.Builder(this).setMessage(R.string.del_config_comfirm)
                        .setPositiveButton(android.R.string.ok) { _, _ ->
                            MmkvManager.removeServer(editGuid)
                            finish()
                        }
                        .setNegativeButton(android.R.string.cancel) { _, _ ->
                            // do nothing
                        }
                        .show()
                } else {
                    MmkvManager.removeServer(editGuid)
                    finish()
                }
            } else {
                toast(R.string.toast_action_not_allowed)
            }
        }
        return true
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menuInflater.inflate(R.menu.action_server, menu)

        val delButton = menu.findItem(R.id.del_config)
        delButton?.isVisible = editGuid.isNotEmpty() && !isRunning

        return super.onCreateOptionsMenu(menu)
    }

    override fun onOptionsItemSelected(item: MenuItem) = when (item.itemId) {
        R.id.del_config -> {
            deleteServer()
            true
        }

        R.id.save_config -> {
            saveServer()
            true
        }

        else -> super.onOptionsItemSelected(item)
    }
}
