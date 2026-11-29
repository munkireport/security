var formatSecurityFirewall = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == '1' ? '<span class="label label-success">'+i18n.t('enabled')+'</span>' :
    colvar = colvar == '2' ? '<span class="label label-success">'+i18n.t('security.block_all')+'</span>' :
    (colvar === '0' ? '<span class="label label-danger">'+i18n.t('disabled')+'</span>' : colvar)
    col.html(colvar)
}

var formatConsoleSessionLocked = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == '7' ? '<span class="label label-success">'+i18n.t('security.locked_display_off')+'</span>' :
    colvar = colvar == '6' ? '<span class="label label-warning">'+i18n.t('security.unlocked_display_off')+'</span>' :
    colvar = colvar == '5' ? '<span class="label label-success">'+i18n.t('security.locked_screen_saver')+'</span>' :
    colvar = colvar == '4' ? '<span class="label label-warning">'+i18n.t('security.unlocked_screen_saver')+'</span>' :
    colvar = colvar == '3' ? '<span class="label label-success">'+i18n.t('security.locked_login_window')+'</span>' :
    colvar = colvar == '1' ? '<span class="label label-success">'+i18n.t('yes')+'</span>' :
    (colvar === '0' ? '<span class="label label-info">'+i18n.t('no')+'</span>' : 
    colvar = "")
    col.html(colvar)
}

var formatSecurityFileVaultEncrypted = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == '1' ? '<span class="label label-success">'+i18n.t('encrypted')+'</span>' :
    (colvar === '0' ? '<span class="label label-danger">'+i18n.t('unencrypted')+'</span>' : 
    colvar = '<span class="label label-default">'+i18n.t('unknown')+'</span>')
    col.html(colvar)
}

var formatSecurityGatekeeper = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == 'Active' ? '<span class="label label-success">'+i18n.t('enabled')+'</span>' :
    colvar = (colvar == 'Not Supported' ? '<span class="label label-info">'+i18n.t('unsupported')+'</span>' : 
    colvar = '<span class="label label-danger">'+i18n.t('disabled')+'</span>')
    col.html(colvar)
}

var formatSecurityRootUser = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == '0' ? '<span class="label label-success">'+i18n.t('disabled')+'</span>' :
    colvar = (colvar == '1' ? '<span class="label label-danger">'+i18n.t('enabled')+'</span>' :
    colvar = '<span class="label label-default">'+i18n.t('unknown')+'</span>')
    col.html(colvar)
}

var formatSecurityFirmwarePW = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == 'Yes' ? '<span class="label label-success">'+i18n.t('enabled')+'</span>' :
    colvar = colvar == 'command' ? '<span class="label label-success">'+i18n.t('enabled')+'</span>' :
    colvar = colvar == 'No' ? '<span class="label label-danger">'+i18n.t('disabled')+'</span>' :
    colvar = (colvar == 'Not Supported' ? '<span class="label label-info">'+i18n.t('unsupported')+'</span>' : 
    colvar = '<span class="label label-default">'+i18n.t('unknown')+'</span>')
    col.html(colvar)
}

var formatSecuritySKEL = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == '1' ? '<span class="label label-info">'+i18n.t('security.skel.all-approved')+'</span>' :
    colvar = (colvar == '0' ? '<span class="label label-info">'+i18n.t('security.skel.user-approved')+'</span>' :
    colvar = '<span class="label label-default">'+i18n.t('unknown')+'</span>')
    col.html(colvar)
}

var formatSecuritySecureBoot = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == 'SECUREBOOT_FULL' ? '<span class="label label-success">'+i18n.t('security.full')+'</span>' :
    colvar = colvar == 'SECUREBOOT_MEDIUM' ? '<span class="label label-warning">'+i18n.t('security.medium')+'</span>' :
    colvar = colvar == 'SECUREBOOT_OFF' ? '<span class="label label-danger">'+i18n.t('security.off')+'</span>' :
    colvar = (colvar == 'SECUREBOOT_UNSUPPORTED' ? '<span class="label label-info">'+i18n.t('security.unsupported')+'</span>' : 
    colvar = '<span class="label label-default">'+i18n.t('unknown')+'</span>')
    col.html(colvar)
}

var formatSecurityExternalBoot = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == 'EXTERNALBOOT_ON' ? '<span class="label label-danger">'+i18n.t('security.on')+'</span>' :
    colvar = colvar == 'EXTERNALBOOT_OFF' ? '<span class="label label-success">'+i18n.t('security.off')+'</span>' :
    colvar = (colvar == 'EXTERNALBOOT_UNSUPPORTED' ? '<span class="label label-info">'+i18n.t('security.unsupported')+'</span>' : 
    colvar = '<span class="label label-default">'+i18n.t('unknown')+'</span>')
    col.html(colvar)
}

var formatASSecurityMode = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == 'FULL_SECURITY' ? '<span class="label label-success">'+i18n.t('security.full')+'</span>' :
    colvar = colvar == 'REDUCED_SECURITY' ? '<span class="label label-warning">'+i18n.t('security.reduced')+'</span>' :
    colvar = colvar == 'PERMISSIVE_SECURITY' ? '<span class="label label-danger">'+i18n.t('security.permissive')+'</span>' :
    colvar = (colvar == 'SECURITYMODE_UNSUPPORTED' ? '<span class="label label-info">'+i18n.t('security.unsupported')+'</span>' : 
    colvar = '<span class="label label-default">'+i18n.t('unknown')+'</span>')
    col.html(colvar)
}

var formatSecurityThirdPartyKexts = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == 'Enabled' ? '<span class="label label-warning">'+i18n.t('enabled')+'</span>' :
    colvar = colvar == 'Disabled' ? '<span class="label label-success">'+i18n.t('disabled')+'</span>' :
    colvar = (colvar == 'UNSUPPORTED' ? '<span class="label label-info">'+i18n.t('security.unsupported')+'</span>' : 
    colvar = '<span class="label label-default">'+i18n.t('unknown')+'</span>')
    col.html(colvar)
}

var formatSecurityActivationLock = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    colvar = colvar == 'activation_lock_enabled' ? '<span class="label label-danger">'+i18n.t('enabled')+'</span>' :
    colvar = colvar == 'activation_lock_disabled' ? '<span class="label label-success">'+i18n.t('disabled')+'</span>' :
    colvar = (colvar == 'not_supported' ? '<span class="label label-info">'+i18n.t('security.unsupported')+'</span>' : 
    colvar = '<span class="label label-default">'+i18n.t('unknown')+'</span>')
    col.html(colvar)
}

// Optional: formatters for EDR fields (keep simple labels)
var formatSecurityEdrBool = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    if(colvar === ''){ col.html('<span class="label label-warning">'+i18n.t('unknown')+'</span>'); return; }
    col.html(colvar == '1' ? '<span class="label label-success">'+i18n.t('yes')+'</span>' : '<span class="label label-danger">'+i18n.t('no')+'</span>');
}

var formatSecuritySSHUsers = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    
    if(colvar){
        if(colvar.toLowerCase().includes('all users') || 
           colvar.toLowerCase().includes('all users permitted')){
            col.html('<span class="label label-danger">'+colvar+'</span>');
        } else if(colvar.toLowerCase().includes('disabled')){
            col.html('<span class="label label-success">'+colvar+'</span>');
        } else {
            col.html('<span class="label label-warning">'+colvar+'</span>');
        }
    }
}

var formatSecuritySSHGroups = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    
    if(colvar){
        if(colvar.toLowerCase().includes('all groups') || 
           colvar.toLowerCase().includes('all users') || 
           colvar.toLowerCase().includes('all users permitted')){
            col.html('<span class="label label-danger">'+colvar+'</span>');
        } else if(colvar.toLowerCase().includes('disabled')){
            col.html('<span class="label label-success">'+colvar+'</span>');
        } else {
            col.html('<span class="label label-warning">'+colvar+'</span>');
        }
    }
}

var formatSecurityARDUsers = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    
    if(colvar){
        if(colvar.toLowerCase().includes('all users') || 
           colvar.toLowerCase().includes('all users permitted')){
            col.html('<span class="label label-danger">'+colvar+'</span>');
        } else if(colvar.toLowerCase().includes('disabled')){
            col.html('<span class="label label-success">'+colvar+'</span>');
        } else {
            col.html('<span class="label label-warning">'+colvar+'</span>');
        }
    }
}

var formatSecurityARDGroups = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    
    if(colvar){
        if(colvar.toLowerCase().includes('all groups') || 
           colvar.toLowerCase().includes('all users') || 
           colvar.toLowerCase().includes('all users permitted')){
            col.html('<span class="label label-danger">'+colvar+'</span>');
        } else if(colvar.toLowerCase().includes('disabled')){
            col.html('<span class="label label-success">'+colvar+'</span>');
        } else {
            col.html('<span class="label label-warning">'+colvar+'</span>');
        }
    }
}

var formatSecuritytimestampToMoment =  function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    if (colvar > 0){
        var date = new Date(parseInt(colvar) * 1000);
        col.html('<span title="'+moment(date).fromNow()+'">'+moment(date).format('llll')+'</span>')
    }
}

// Filters

var fv_state = function(colNumber, d){
    // Look for 'Enabled' keyword
    if(d.search.value.match(/^filevault_off$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '!= 1';
        // Clear global search
        d.search.value = '';
    }

    // Look for 'Disabled' keyword
    if(d.search.value.match(/^filevault_on$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 1';
        // Clear global search
        d.search.value = '';
    }

    // Look for 'Unknown' keyword
    if(d.search.value.match(/^filevault_unknown$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'IS NULL';
        // Clear global search
        d.search.value = '';
    }
}

var ssh_state = function(colNumber, d){
    // Look for 'Enabled' keyword
    if(d.search.value.match(/^ssh_off$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'SSH Disabled';
        // Clear global search
        d.search.value = '';
    }

    // Look for 'Disabled' keyword
    if(d.search.value.match(/^ssh_on$/))
    {
        // Add column specific search
        // Use not-equals to avoid unsupported regex on server side
        d.columns[colNumber].search.value = '!= SSH Disabled';
        // Clear global search
        d.search.value = '';
    }
}


var gatekeeper_state = function(colNumber, d){
    // Look for 'Enabled' keyword
    if(d.search.value.match(/^gatekeepr_off$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Disabled';
        // Clear global search
        d.search.value = '';
    }

    // Look for 'Disabled' keyword
    if(d.search.value.match(/^gatekeepr_on$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Active';
        // Clear global search
        d.search.value = '';
    }
}

var sip_state = function(colNumber, d){
    // Look for 'Enabled' keyword
    if(d.search.value.match(/^sip_off$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Disabled';
        // Clear global search
        d.search.value = '';
    }

    // Look for 'Disabled' keyword
    if(d.search.value.match(/^sip_on$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Active';
        // Clear global search
        d.search.value = '';
    }
    
    // Look for 'Disabled' keyword
    if(d.search.value.match(/^sip_no_support$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Not Supported';
        // Clear global search
        d.search.value = '';
    }
}

var firewall_state = function(colNumber, d){
    // Look for 'Enabled' keyword
    if(d.search.value.match(/^firewall_off$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 0';
        // Clear global search
        d.search.value = '';
    }

    // Look for 'Disabled' keyword
    if(d.search.value.match(/^firewall_on$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 1';
        // Clear global search
        d.search.value = '';
    }
    
    // Look for 'Disabled' keyword
    if(d.search.value.match(/^firewall_stealth$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 2';
        // Clear global search
        d.search.value = '';
    }
}

// Firmware password filter (Yes/No/Not Supported)
var firmwarepw_state = function(colNumber, d){
    if(d.search.value.match(/^firmwarepw_enabled$/))
    {
        d.columns[colNumber].search.value = 'Yes';
        d.search.value = '';
    }
    if(d.search.value.match(/^firmwarepw_disabled$/))
    {
        d.columns[colNumber].search.value = 'No';
        d.search.value = '';
    }
    if(d.search.value.match(/^firmwarepw_unsupported$/))
    {
        d.columns[colNumber].search.value = 'Not Supported';
        d.search.value = '';
    }
}

var console_session_locked_state = function(colNumber, d){
    // Look for '7' keyword
    if(d.search.value.match(/^console_session_locked_yes_do/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 7';
        // Clear global search
        d.search.value = '';
    }

    // Look for '6' keyword
    if(d.search.value.match(/^console_session_locked_no_do/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 6';
        // Clear global search
        d.search.value = '';
    }

    // Look for '5' keyword
    if(d.search.value.match(/^console_session_locked_yes_ss/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 5';
        // Clear global search
        d.search.value = '';
    }

    // Look for '4' keyword
    if(d.search.value.match(/^console_session_locked_no_ss/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 4';
        // Clear global search
        d.search.value = '';
    }

    // Look for '3' keyword
    if(d.search.value.match(/^console_session_locked_yes_lw/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 3';
        // Clear global search
        d.search.value = '';
    }

    // Look for '1' keyword
    if(d.search.value.match(/^console_session_locked_yes/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 1';
        // Clear global search
        d.search.value = '';
    }

    // Look for '0' keyword
    if(d.search.value.match(/^console_session_locked_no/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = '= 0';
        // Clear global search
        d.search.value = '';
    }
}

var third_party_kexts_state = function(colNumber, d){
    // Look for 'third_party_kexts = Enabled' keyword
    if(d.search.value.match(/^third_party_kexts = Enabled$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Enabled';
        // Clear global search
        d.search.value = '';
    }

    // Look for 'third_party_kexts = Disabled' keyword
    if(d.search.value.match(/^third_party_kexts = Disabled$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Disabled';
        // Clear global search
        d.search.value = '';
    }
}

// SKEL (Secure Kext Loading) state filter
var skel_state = function(colNumber, d){
    // Match 'skel_state = 0'
    if(d.search.value.match(/^skel_state\s*=\s*0$/))
    {
        d.columns[colNumber].search.value = '= 0';
        d.search.value = '';
    }
    // Match 'skel_state = 1'
    if(d.search.value.match(/^skel_state\s*=\s*1$/))
    {
        d.columns[colNumber].search.value = '= 1';
        d.search.value = '';
    }
}

// Root user enabled/disabled filter
var root_user_state = function(colNumber, d){
    // Match 'root_user = 0' (disabled)
    if(d.search.value.match(/^root_user\s*=\s*0$/))
    {
        d.columns[colNumber].search.value = '= 0';
        d.search.value = '';
    }
    // Match 'root_user = 1' (enabled)
    if(d.search.value.match(/^root_user\s*=\s*1$/))
    {
        d.columns[colNumber].search.value = '= 1';
        d.search.value = '';
    }
}

var user_mdm_control_state = function(colNumber, d){
    // Look for 'user_mdm_control = Enabled' keyword
    if(d.search.value.match(/^user_mdm_control = Enabled$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Enabled';
        // Clear global search
        d.search.value = '';
    }

    // Look for 'user_mdm_control = Disabled' keyword
    if(d.search.value.match(/^user_mdm_control = Disabled$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Disabled';
        // Clear global search
        d.search.value = '';
    }
}

var dep_mdm_control_state = function(colNumber, d){
    // Look for 'dep_mdm_control = Enabled' keyword
    if(d.search.value.match(/^dep_mdm_control = Enabled$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Enabled';
        // Clear global search
        d.search.value = '';
    }

    // Look for 'dep_mdm_control = Disabled' keyword
    if(d.search.value.match(/^dep_mdm_control = Disabled$/))
    {
        // Add column specific search
        d.columns[colNumber].search.value = 'Disabled';
        // Clear global search
        d.search.value = '';
    }
}

// Generic filter hooks used by listing when search_component name matches
var edr_active_state = function(colNumber, d){
    if(d.search.value.match(/^edr_active_yes$/)){
        d.columns[colNumber].search.value = '= 1';
        d.search.value = '';
    }
    if(d.search.value.match(/^edr_active_no$/)){
        d.columns[colNumber].search.value = '= 0';
        d.search.value = '';
    }
    if(d.search.value.match(/^edr_active_unknown$/)){
        d.columns[colNumber].search.value = 'IS NULL';
        d.search.value = '';
    }
}

var edr_present_state = function(colNumber, d){
    if(d.search.value.match(/^edr_present_yes$/)){
        d.columns[colNumber].search.value = '= 1';
        d.search.value = '';
    }
    if(d.search.value.match(/^edr_present_no$/)){
        d.columns[colNumber].search.value = '= 0';
        d.search.value = '';
    }
    if(d.search.value.match(/^edr_present_unknown$/)){
        d.columns[colNumber].search.value = 'IS NULL';
        d.search.value = '';
    }
}

// Activation Lock filter
var activation_lock_state = function(colNumber, d){
    if(d.search.value.match(/^activation_lock_enabled$/))
    {
        d.columns[colNumber].search.value = 'activation_lock_enabled';
        d.search.value = '';
    }
    if(d.search.value.match(/^activation_lock_disabled$/))
    {
        d.columns[colNumber].search.value = 'activation_lock_disabled';
        d.search.value = '';
    }
    if(d.search.value.match(/^activation_lock_unsupported$/))
    {
        // Note: DB stores 'not_supported'
        d.columns[colNumber].search.value = 'not_supported';
        d.search.value = '';
    }
}