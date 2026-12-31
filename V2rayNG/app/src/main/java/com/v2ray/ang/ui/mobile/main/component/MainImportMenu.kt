package com.v2ray.ang.ui.mobile.main.component

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import com.v2ray.ang.R
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.isComplexType
import com.v2ray.ang.ui.mobile.compose.AppDropdownMenuItems
import com.v2ray.ang.ui.mobile.compose.SelectListDialog
import com.v2ray.ang.ui.mobile.main.MainAction

internal enum class ImportMenuAction(@StringRes val labelRes: Int, val action: MainAction) {
    QRCode(R.string.menu_item_import_config_qrcode, MainAction.ImportQRcode),
    Clipboard(R.string.menu_item_import_config_clipboard, MainAction.ImportClipboard),
    LocalFile(R.string.menu_item_import_config_local, MainAction.ImportConfigLocal),
    PolicyGroup(R.string.menu_item_import_config_policy_group, MainAction.ImportManually(EConfigType.POLICYGROUP.value)),
    ProxyChain(R.string.menu_item_import_config_proxy_chain, MainAction.ImportManually(EConfigType.PROXYCHAIN.value)),
    Vmess(R.string.menu_item_import_config_manually_vmess, MainAction.ImportManually(EConfigType.VMESS.value)),
    Vless(R.string.menu_item_import_config_manually_vless, MainAction.ImportManually(EConfigType.VLESS.value)),
    Shadowsocks(R.string.menu_item_import_config_manually_ss, MainAction.ImportManually(EConfigType.SHADOWSOCKS.value)),
    Socks(R.string.menu_item_import_config_manually_socks, MainAction.ImportManually(EConfigType.SOCKS.value)),
    Http(R.string.menu_item_import_config_manually_http, MainAction.ImportManually(EConfigType.HTTP.value)),
    Trojan(R.string.menu_item_import_config_manually_trojan, MainAction.ImportManually(EConfigType.TROJAN.value)),
    WireGuard(R.string.menu_item_import_config_manually_wireguard, MainAction.ImportManually(EConfigType.WIREGUARD.value)),
    Hysteria2(R.string.menu_item_import_config_manually_hysteria2, MainAction.ImportManually(EConfigType.HYSTERIA2.value)),
    Masque(R.string.menu_item_import_config_manually_masque, MainAction.ImportManually(EConfigType.MASQUE.value)),
    Tuic(R.string.menu_item_import_config_manually_tuic, MainAction.ImportManually(EConfigType.TUIC.value)),
    Snell(R.string.menu_item_import_config_manually_snell, MainAction.ImportManually(EConfigType.SNELL.value)),
    Mieru(R.string.menu_item_import_config_manually_mieru, MainAction.ImportManually(EConfigType.MIERU.value)),
    Sudoku(R.string.menu_item_import_config_manually_sudoku, MainAction.ImportManually(EConfigType.SUDOKU.value)),
    TrustTunnel(R.string.menu_item_import_config_manually_trusttunnel, MainAction.ImportManually(EConfigType.TRUSTTUNNEL.value)),
    Ssh(R.string.menu_item_import_config_manually_ssh, MainAction.ImportManually(EConfigType.SSH.value)),
    ShadowQuic(R.string.menu_item_import_config_manually_shadowquic, MainAction.ImportManually(EConfigType.SHADOWQUIC.value)),
    Juicity(R.string.menu_item_import_config_manually_juicity, MainAction.ImportManually(EConfigType.JUICITY.value)),
    GooseRelay(R.string.menu_item_import_config_manually_gooserelay, MainAction.ImportManually(EConfigType.GOOSERELAY.value)),
    ShadowTls(R.string.menu_item_import_config_manually_shadowtls, MainAction.ImportManually(EConfigType.SHADOWTLS.value)),
    Dnstt(R.string.menu_item_import_config_manually_dnstt, MainAction.ImportManually(EConfigType.DNSTT.value)),
    MasterDns(R.string.menu_item_import_config_manually_masterdns, MainAction.ImportManually(EConfigType.MASTERDNS.value)),
    Soar(R.string.menu_item_import_config_manually_soar, MainAction.ImportManually(EConfigType.SOAR.value)),
    Psiphon(R.string.menu_item_import_config_manually_psiphon, MainAction.ImportManually(EConfigType.PSIPHON.value)),
    Tor(R.string.menu_item_import_config_manually_tor, MainAction.ImportManually(EConfigType.TOR.value)),
    Warp(R.string.menu_item_import_config_manually_warp, MainAction.ImportManually(EConfigType.WARP.value)),
    AmneziaWg(R.string.menu_item_import_config_manually_amneziawg, MainAction.ImportManually(EConfigType.AMNEZIAWG.value)),
    OpenVpn(R.string.menu_item_import_config_manually_openvpn, MainAction.ImportManually(EConfigType.OPENVPN.value)),
    OpenConnect(R.string.menu_item_import_config_manually_openconnect, MainAction.ImportManually(EConfigType.OPENCONNECT.value)),
    IkeV2(R.string.menu_item_import_config_manually_ikev2, MainAction.ImportManually(EConfigType.IKEV2.value)),
    Sstp(R.string.menu_item_import_config_manually_sstp, MainAction.ImportManually(EConfigType.SSTP.value)),
    Tailscale(R.string.menu_item_import_config_manually_tailscale, MainAction.ImportManually(EConfigType.TAILSCALE.value)),
    Bond(R.string.menu_item_import_config_manually_bond, MainAction.ImportManually(EConfigType.BOND.value)),
    Call(R.string.menu_item_import_config_manually_call, MainAction.ImportManually(EConfigType.CALL.value)),
    AnyTls(R.string.menu_item_import_config_manually_anytls, MainAction.ImportManually(EConfigType.ANYTLS.value)),
    Naive(R.string.menu_item_import_config_manually_naive, MainAction.ImportManually(EConfigType.NAIVE.value))
}

enum class MainMoreMenuAction(@StringRes val labelRes: Int) {
    RestartService(R.string.title_service_restart),
    DeleteAll(R.string.title_del_all_config),
    DeleteDuplicate(R.string.title_del_duplicate_config),
    DeleteInvalid(R.string.title_del_invalid_config),
    ExportAll(R.string.title_export_all),
    LocateSelected(R.string.title_locate_selected_config),
    SortByTestResults(R.string.title_sort_by_test_results),
    TestAll(R.string.title_ping_all_server),
    TestAllRealPing(R.string.title_real_ping_all_server),
    UpdateSubscriptions(R.string.title_sub_update),
    UpdateSubscriptionsMore(R.string.title_sub_update_more)
}

internal enum class ServerMenuAction(
    @StringRes val labelRes: Int,
    val isShareAction: Boolean,
    val supportsComplexProfiles: Boolean,
) {
    ShareQRCode(R.string.share_method_qrcode, isShareAction = true, supportsComplexProfiles = false),
    ShareClipboard(R.string.share_method_clipboard, isShareAction = true, supportsComplexProfiles = false),
    ShareFullContent(R.string.share_method_full_content, isShareAction = true, supportsComplexProfiles = true),
    Edit(R.string.action_edit, isShareAction = false, supportsComplexProfiles = true),
    Delete(R.string.action_delete, isShareAction = false, supportsComplexProfiles = true),
}

internal fun serverMenuActions(
    isComplexProfile: Boolean,
    includeManagementActions: Boolean,
): List<ServerMenuAction> = ServerMenuAction.entries.filter { action ->
    (includeManagementActions || action.isShareAction) && (!isComplexProfile || action.supportsComplexProfiles)
}

@Composable
fun ImportMenuContent(onAction: (MainAction) -> Unit) = AppDropdownMenuItems(
    items = ImportMenuAction.entries,
    labelRes = { it.labelRes },
    onSelected = { onAction(it.action) }
)

@Composable
fun MoreMenuContent(onSelected: (MainMoreMenuAction) -> Unit) = AppDropdownMenuItems(
    items = MainMoreMenuAction.entries,
    labelRes = { it.labelRes },
    onSelected = onSelected
)

@Composable
fun ShareMethodDialog(
    guid: String,
    profile: ProfileItem,
    more: Boolean,
    onDismiss: () -> Unit,
    onAction: (MainAction) -> Unit,
    onRemove: (String, String) -> Unit,
) {
    val menuActions = serverMenuActions(
        isComplexProfile = profile.configType.isComplexType(),
        includeManagementActions = more,
    )
    SelectListDialog(
        options = menuActions,
        optionText = { stringResource(it.labelRes) },
        onSelected = { action ->
            onDismiss()
            action.dispatch(guid, profile, onAction, onRemove)
        },
        onDismiss = onDismiss
    )
}

internal fun ServerMenuAction.dispatch(guid: String, profile: ProfileItem, onAction: (MainAction) -> Unit, onRemove: (String, String) -> Unit) {
    when (this) {
        ServerMenuAction.ShareQRCode -> onAction(MainAction.ShareQRCode(guid))
        ServerMenuAction.ShareClipboard -> onAction(MainAction.ShareClipboard(guid))
        ServerMenuAction.ShareFullContent -> onAction(MainAction.ShareFullContent(guid))
        ServerMenuAction.Edit -> onAction(MainAction.EditServer(guid, profile))
        ServerMenuAction.Delete -> onRemove(guid, profile.remarks)
    }
}
