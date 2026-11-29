<div class="col-lg-4">
    <h4><i class="fa fa-key fa-fixed"></i> <span data-i18n="security.security"></span></h4>
    <table id="security-data" class="table"></table>
</div>

<script>
$(document).on('appReady', function(){
    window.getSecurityDetailData = window.getSecurityDetailData || function() {
        if (window.mrSecurityDetailData) {
            return $.Deferred().resolve(window.mrSecurityDetailData).promise();
        }

        if (!window.mrSecurityDetailPromise) {
            window.mrSecurityDetailPromise = $.getJSON(appUrl + '/module/security/get_data/' + serialNumber)
                .done(function(data) {
                    window.mrSecurityDetailData = data;
                })
                .fail(function() {
                    window.mrSecurityDetailPromise = null;
                });
        }

        return window.mrSecurityDetailPromise;
    };

    var row = function(label, valueHtml) {
        return '<tr><th>' + label + '</th><td>' + (valueHtml || '') + '</td></tr>';
    };

    var labelByState = function(value) {
        if (value == 'Active' || value == 'Yes' || value == 'command') {
            return '<span class="label label-success">' + i18n.t('enabled') + '</span>';
        }
        return value == 'Not Supported'
            ? '<span class="label label-info">' + i18n.t('unsupported') + '</span>'
            : '<span class="label label-danger">' + i18n.t('disabled') + '</span>';
    };

    var userGroupLabel = function(text, includeAllGroups) {
        if (!text) {
            return '';
        }

        var lower = String(text).toLowerCase();
        if (lower.includes('all users') || lower.includes('all users permitted') || (includeAllGroups && lower.includes('all groups'))) {
            return '<span class="label label-danger">' + text + '</span>';
        } else if (lower.includes('disabled')) {
            return '<span class="label label-success">' + text + '</span>';
        }
        return '<span class="label label-warning">' + text + '</span>';
    };

    var formattedAppleSetupTimestamp = function(timestamp) {
        if (timestamp > 0) {
            var date = new Date(parseInt(timestamp, 10) * 1000);
            return '<span title="' + moment(date).fromNow() + '">' + moment(date).format('llll') + '</span>';
        }
        return '';
    };

    var consoleSessionLockedLabel = function(value) {
        switch(parseInt(value, 10)){
            case 7:
                return '<span class="label label-success">' + i18n.t('security.locked_display_off') + '</span>';
            case 6:
                return '<span class="label label-warning">' + i18n.t('security.unlocked_display_off') + '</span>';
            case 5:
                return '<span class="label label-success">' + i18n.t('security.locked_screen_saver') + '</span>';
            case 4:
                return '<span class="label label-warning">' + i18n.t('security.unlocked_screen_saver') + '</span>';
            case 3:
                return '<span class="label label-success">' + i18n.t('security.locked_login_window') + '</span>';
            case 1:
                return '<span class="label label-success">' + i18n.t('yes') + '</span>';
            case 0:
                return '<span class="label label-info">' + i18n.t('no') + '</span>';
            default:
                return '';
        }
    };

    var firewallStateLabel = function(state) {
        if (state == 1) {
            return '<span class="label label-success">' + i18n.t('enabled') + '</span>';
        }
        if (state == 2) {
            return '<span class="label label-success">' + i18n.t('security.block_all') + '</span>';
        }
        return '<span class="label label-danger">' + i18n.t('disabled') + '</span>';
    };

    var skelStateLabel = function(state) {
        if (state == 1) {
            return '<span class="label label-info">' + i18n.t('security.skel.all-approved') + '</span>';
        }
        return state == 0
            ? '<span class="label label-info">' + i18n.t('security.skel.user-approved') + '</span>'
            : '<span class="label label-default">' + i18n.t('unknown') + '</span>';
    };

    var t2SecureBootLabel = function(value) {
        switch(value){
            case 'SECUREBOOT_FULL':
                return '<span class="label label-success">' + i18n.t('security.full') + '</span>';
            case 'SECUREBOOT_MEDIUM':
                return '<span class="label label-warning">' + i18n.t('security.medium') + '</span>';
            case 'SECUREBOOT_OFF':
                return '<span class="label label-danger">' + i18n.t('security.off') + '</span>';
            case 'SECUREBOOT_UNSUPPORTED':
                return '<span class="label label-info">' + i18n.t('security.unsupported') + '</span>';
            default:
                return '<span class="label label-default">' + i18n.t('unknown') + '</span>';
        }
    };

    var t2ExternalBootLabel = function(value) {
        switch(value){
            case 'EXTERNALBOOT_ON':
                return '<span class="label label-danger">' + i18n.t('security.on') + '</span>';
            case 'EXTERNALBOOT_OFF':
                return '<span class="label label-success">' + i18n.t('security.off') + '</span>';
            case 'EXTERNALBOOT_UNSUPPORTED':
                return '<span class="label label-info">' + i18n.t('security.unsupported') + '</span>';
            default:
                return '<span class="label label-default">' + i18n.t('unknown') + '</span>';
        }
    };

    var securityModeLabel = function(value) {
        switch(value){
            case 'FULL_SECURITY':
                return '<span class="label label-success">' + i18n.t('security.full') + '</span>';
            case 'REDUCED_SECURITY':
                return '<span class="label label-warning">' + i18n.t('security.reduced') + '</span>';
            case 'PERMISSIVE_SECURITY':
                return '<span class="label label-danger">' + i18n.t('security.permissive') + '</span>';
            case 'SECURITYMODE_UNSUPPORTED':
                return '<span class="label label-info">' + i18n.t('security.unsupported') + '</span>';
            default:
                return '<span class="label label-default">' + i18n.t('unknown') + '</span>';
        }
    };

    var securityToggleLabel = function(value) {
        if (value == 'Enabled') {
            return '<span class="label label-warning">' + i18n.t('enabled') + '</span>';
        }
        return value == 'UNSUPPORTED'
            ? '<span class="label label-info">' + i18n.t('security.unsupported') + '</span>'
            : '<span class="label label-success">' + i18n.t('disabled') + '</span>';
    };


    var edrBoolLabel = function(value) {
        if (typeof value === 'undefined' || value === null || value === '') {
            return '<span class="label label-warning">' + i18n.t('unknown') + '</span>';
        }
        return parseInt(value, 10) === 1
            ? '<span class="label label-success">' + i18n.t('yes') + '</span>'
            : '<span class="label label-danger">' + i18n.t('no') + '</span>';
    };

    var activationLockLabel = function(value) {
        if (value == 'activation_lock_enabled') {
            return '<span class="label label-danger">' + i18n.t('enabled') + '</span>';
        }
        return value == 'not_supported'
            ? '<span class="label label-info">' + i18n.t('security.unsupported') + '</span>'
            : '<span class="label label-success">' + i18n.t('disabled') + '</span>';
    };

    // Get security data
    window.getSecurityDetailData().done(function( data ) {
        var tableHtml = [];

        $.each(data, function(index, item){
            var bodyRows = [
                row(i18n.t('security.gatekeeper'), labelByState(item.gatekeeper)),
                row(i18n.t('security.sip'), labelByState(item.sip)),
                row(i18n.t('security.edr_present'), edrBoolLabel(item.edr_present)),
                row(i18n.t('security.edr_vendor'), item.edr_vendor ? item.edr_vendor : '<span class="label label-warning">' + i18n.t('unknown') + '</span>'),
                row(i18n.t('security.edr_active'), edrBoolLabel(item.edr_active)),
                row(i18n.t('security.ssh_groups'), userGroupLabel(item.ssh_groups, true)),
                row(i18n.t('security.ssh_users'), userGroupLabel(item.ssh_users, false)),
                row(i18n.t('security.ard_users'), userGroupLabel(item.ard_users, false)),
                row(i18n.t('security.ard_groups'), userGroupLabel(item.ard_groups, true)),
                row(i18n.t('security.apple_setup_timestamp'), formattedAppleSetupTimestamp(item.apple_setup_timestamp)),
                row(i18n.t('security.console_session_locked'), consoleSessionLockedLabel(item.console_session_locked)),
                row(i18n.t('security.firmwarepw'), labelByState(item.firmwarepw)),
                row(i18n.t('security.firewall_state'), firewallStateLabel(item.firewall_state)),
                row(i18n.t('security.skel.kext-loading'), skelStateLabel(item.skel_state)),
                row(i18n.t('security.t2_secureboot'), t2SecureBootLabel(item.t2_secureboot)),
                row(i18n.t('security.t2_externalboot'), t2ExternalBootLabel(item.t2_externalboot)),
                row(i18n.t('security.security_mode'), securityModeLabel(item.as_security_mode)),
                row(i18n.t('security.third_party_kexts'), securityToggleLabel(item.as_third_party_kexts)),
                row(i18n.t('security.user_mdm_control'), securityToggleLabel(item.as_user_mdm_control)),
                row(i18n.t('security.dep_mdm_control'), securityToggleLabel(item.as_dep_mdm_control)),
                row(i18n.t('security.activation_lock_status'), activationLockLabel(item.activation_lock))
            ];
            tableHtml.push('<tbody>' + bodyRows.join('') + '</tbody>');
        });

        $('#security-data').html(tableHtml.join(''));
    });
});
</script>
