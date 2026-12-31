package com.v2ray.ang.ui.mobile.server

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.Composable
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.v2ray.ang.R
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.ui.mobile.compose.FormDropdownField
import com.v2ray.ang.ui.mobile.compose.FormTextField
import com.v2ray.ang.ui.mobile.compose.SettingsSwitchItem

/**
 * Generic editor for every sing-box profile type. The type arrives as the
 * "createConfigType" intent extra for both manual creation and editing;
 * the fields render from [SingBoxFieldSpecs] for that type.
 */
class ServerSingBoxActivity : BaseServerActivity() {

    override val serverConfigType: EConfigType
        get() = EConfigType.fromInt(intent.getIntExtra("createConfigType", 0))
            ?.takeIf { it.isSingBoxType() }
            ?: EConfigType.TUIC

    @Composable
    override fun ScreenContent() {
        val uiState = rememberSaveable(saver = ServerUiState.Saver) {
            ServerUiState.from(initialConfig = initialConfig)
        }.apply {
            // An existing profile's stored type wins over the intent extra.
            configType = initialConfig.configType
                .takeIf { it.isSingBoxType() } ?: serverConfigType
        }
        val type = uiState.configType

        ServerEditorScaffold(
            title = type.toString(),
            onSaveClick = { saveServer(uiState) }
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FormTextField(
                    label = stringResource(R.string.server_lab_remarks),
                    value = uiState.remarks,
                    onValueChange = { uiState.remarks = it },
                    isError = uiState.isRemarksError
                )
                if (SingBoxFieldSpecs.showsAddress(type)) {
                    FormTextField(
                        label = stringResource(
                            if (type in SingBoxFieldSpecs.DNS_TUNNEL_TYPES) {
                                R.string.sb_tunnel_domain
                            } else {
                                R.string.server_lab_address
                            }
                        ),
                        value = uiState.address,
                        onValueChange = { uiState.address = it },
                        isError = uiState.isAddressError
                    )
                }
                if (SingBoxFieldSpecs.showsPort(type)) {
                    FormTextField(
                        label = stringResource(R.string.server_lab_port),
                        value = uiState.port,
                        onValueChange = { uiState.port = it },
                        keyboardType = KeyboardType.Number,
                        isError = uiState.isPortError
                    )
                }
                SingBoxFieldSpecs.specsFor(type).forEach { spec ->
                    SpecField(
                        spec = spec,
                        value = uiState.singBoxValues[spec.key].orEmpty(),
                        onValueChange = { value ->
                            uiState.singBoxValues =
                                uiState.singBoxValues + (spec.key to value)
                        }
                    )
                }
            }
        }
    }

    @Composable
    private fun SpecField(
        spec: SingBoxFieldSpecs.Spec,
        value: String,
        onValueChange: (String) -> Unit,
    ) {
        val label = stringResource(spec.labelRes)
        when (spec.kind) {
            SingBoxFieldSpecs.Kind.SWITCH -> SettingsSwitchItem(
                title = label,
                checked = value.equals("true", ignoreCase = true),
                onCheckedChange = { onValueChange(it.toString()) }
            )
            SingBoxFieldSpecs.Kind.DROPDOWN -> FormDropdownField(
                label,
                value,
                spec.options,
                onValueChange,
                editable = true
            )
            SingBoxFieldSpecs.Kind.NUMBER -> FormTextField(
                label, value, onValueChange, keyboardType = KeyboardType.Number
            )
            SingBoxFieldSpecs.Kind.DECIMAL -> FormTextField(
                label, value, onValueChange, keyboardType = KeyboardType.Decimal
            )
            SingBoxFieldSpecs.Kind.MULTILINE -> FormTextField(
                label, value, onValueChange, maxLines = 10
            )
            SingBoxFieldSpecs.Kind.TEXT -> FormTextField(label, value, onValueChange)
        }
    }
}
