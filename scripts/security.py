#!/usr/local/munkireport/munkireport-python3
"""
Extracts information about SIP, Gatekeeper, and users who have remote access.
"""

import os
import sys
import subprocess
import grp
import platform
import plistlib
import datetime

sys.path.insert(0, '/usr/local/munkireport')

try:
    from munkilib import FoundationPlist  # type: ignore
except Exception:
    class FoundationPlist:  # Minimal fallback for local testing
        @staticmethod
        def readPlistFromString(data):
            if isinstance(data, bytes):
                return plistlib.loads(data)
            return plistlib.loads(data.encode('utf-8', errors='ignore'))

        @staticmethod
        def writePlist(obj, path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'wb') as fh:
                plistlib.dump(obj, fh, fmt=plistlib.FMT_XML)

        @staticmethod
        def readPlist(path):
            with open(path, 'rb') as fh:
                return plistlib.load(fh)

try:
    from Foundation import CFPreferencesCopyAppValue  # type: ignore
except Exception:
    def CFPreferencesCopyAppValue(key, domain):
        return None

# Disable PyLint complaining about 'invalid' names and lines too long
# pylint: disable=C0103
# pylint: disable=C0301

def gatekeeper_check():
    """ Gatekeeper checks. Simply calls the spctl and parses status. Requires 10.7+"""

    if float(os.uname()[2][0:2]) >= 11:
        sp = subprocess.Popen(['/usr/sbin/spctl', '--status'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = sp.communicate()
        if "enabled" in out.decode("utf-8", errors="ignore"):
            return "Active"
        else:
            return "Disabled"
    else:
        return "Not Supported"

def activation_lock_check():
    """ Checks if Activation Lock is enabled."""

    try:
        cmd = ['/usr/sbin/system_profiler', 'SPHardwareDataType', '-xml']
        proc = subprocess.Popen(cmd, shell=False, bufsize=-1,
                                stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (output, unused_error) = proc.communicate()

        plist = FoundationPlist.readPlistFromString(output)

        # system_profiler xml is an array
        sp_dict = plist[0]
        items = sp_dict['_items']
        for item in items:
            for key in item:
                if key == "activation_lock_status":
                    return item[key]
            return "not_supported"
    except Exception:
        return "not_supported"

def t2_chip_check():
    """ Checks if T2 chip is present."""

    sp = subprocess.Popen(['/usr/sbin/system_profiler', 'SPiBridgeDataType'], stdout=subprocess.PIPE)
    out, err = sp.communicate()
    if "Apple T2" in out.decode("utf-8", errors="ignore"):
        return True
    else:
        return False

def t2_secureboot_check():
    """ Checks Secure Boot settings from nvram. T2 chip models only. """

    sp = subprocess.Popen(['/usr/sbin/nvram', '94b73556-2197-4702-82a8-3e1337dafbfb:AppleSecureBootPolicy'], stdout=subprocess.PIPE)
    out, err = sp.communicate()
    out_value = out.decode("utf-8", errors="ignore").split("\t")[1].rstrip() 

    if "%02" in out_value:
        secureboot_value = "SECUREBOOT_FULL"
    elif "%01" in out_value:
        secureboot_value = "SECUREBOOT_MEDIUM"
    elif "%00" in out_value:
        secureboot_value = "SECUREBOOT_OFF"
    else:
        secureboot_value = "SECUREBOOT_UNKNOWN"

    return secureboot_value

def t2_externalboot_check():
    """ Checks External Boot settings from nvram. T2 chip models only. """

    sp = subprocess.Popen(['/usr/sbin/nvram', '5eeb160f-45fb-4ce9-b4e3-610359abf6f8:StartupManagerPolicy'], stdout=subprocess.PIPE)
    out, err = sp.communicate()
    out_value = out.decode("utf-8", errors="ignore").split("\t")[1].rstrip()

    if "%03" in out_value:
        externalboot_value = "EXTERNALBOOT_ON"
    elif "%00" in out_value:
        externalboot_value = "EXTERNALBOOT_OFF"
    else:
        externalboot_value = "EXTERNALBOOT_UNKNOWN"

    return externalboot_value

def as_secureboot_check(out_mdmclient):
    """ Checks Secure Boot settings with mdmclient result. Apple Silicon models only. """

    if "SecureBootLevel = full" in out_mdmclient:
        secureboot_value = "SECUREBOOT_FULL"
    elif "SecureBootLevel = medium" in out_mdmclient:
        secureboot_value = "SECUREBOOT_MEDIUM"
    elif "SecureBootLevel = off" in out_mdmclient:
        secureboot_value = "SECUREBOOT_OFF"
    else:
        secureboot_value = "SECUREBOOT_UNKNOWN"

    return secureboot_value

def as_externalboot_check(out_mdmclient):
    """ Checks External Boot settings with mdmclient result. Apple Silicon models only. """

    if "ExternalBootLevel = allowed" in out_mdmclient:
        externalboot_value = "EXTERNALBOOT_ON"
    elif "ExternalBootLevel = disallowed" in out_mdmclient:
        externalboot_value = "EXTERNALBOOT_OFF"
    else:
        externalboot_value = "EXTERNALBOOT_UNKNOWN"

    return externalboot_value

def as_recovery_lock_check(out_mdmclient):
    """ Checks Recovery Lock settings with mdmclient result. Apple Silicon models only. """

    if "IsRecoveryLockEnabled = 1" in out_mdmclient:
        externalboot_value = "Yes"
    elif "IsRecoveryLockEnabled = 0" in out_mdmclient:
        externalboot_value = "No"
    else:
        externalboot_value = "Unknown"

    return externalboot_value

def as_security_mode_check(out_value):
    """ Checks Security Mode settings. Apple Silicon Macs only. """

    if "Security Mode:               Full" in out_value:
        security_mode_value = "FULL_SECURITY"
    elif "Security Mode:               Reduced" in out_value:
        security_mode_value = "REDUCED_SECURITY"
    elif "Security Mode:               Permissive" in out_value:
        security_mode_value = "PERMISSIVE_SECURITY"
    else:
        security_mode_value = "UNKNOWN"

    return security_mode_value

def as_user_mdm_control(out_value):
    """ Checks user allowed MDM Control settings. Apple Silicon Macs only. """

    if "User-allowed MDM Control:    Enabled" in out_value:
        user_mdm_control_value = "Enabled"
    elif "User-allowed MDM Control:    Disabled" in out_value:
        user_mdm_control_value = "Disabled"
    else:
        user_mdm_control_value = "UNKNOWN"

    return user_mdm_control_value

def as_dep_mdm_control(out_value):
    """ Checks DEP allowed MDM Control settings. Apple Silicon Macs only. """

    if "DEP-allowed MDM Control:     Enabled" in out_value:
        dep_mdm_control_value = "Enabled"
    elif "DEP-allowed MDM Control:     Disabled" in out_value:
        dep_mdm_control_value = "Disabled"
    else:
        dep_mdm_control_value = "UNKNOWN"

    return dep_mdm_control_value

def as_third_party_kexts(out_value):
    """ Checks 3rd party kext settings. Apple Silicon Macs only. """

    if "3rd Party Kexts Status:      Enabled" in out_value:
        third_party_kexts_value = "Enabled"
    elif "3rd Party Kexts Status:      Disabled" in out_value:
        third_party_kexts_value = "Disabled"
    else:
        third_party_kexts_value = "UNKNOWN"

    return third_party_kexts_value

def sip_check():
    """ SIP checks. We need to be running 10.11 or newer."""

    if float(os.uname()[2][0:2]) >= 15:
        sp = subprocess.Popen(['/usr/bin/csrutil', 'status'],
                              stdout=subprocess.PIPE,
                              universal_newlines=True)
        out, err = sp.communicate()

        # just read the first line of the output, the
        # System Integrity Protection status: ....
        # search for a full stop, as custom configurations don't have
        # that there.
        first_line = out.split("\n")[0]
        if "enabled." in first_line:
            return "Active"
        else:
            return "Disabled"
    else:
        return "Not Supported"

def ssh_user_access_check():
    """Check for users who can log in via SSH
    using the built-in group reporting.
    Checks for explicitly added users , both local and directory based."""

    #Check first that SSH is enabled!
    sp = subprocess.Popen(['/usr/sbin/systemsetup', '-getremotelogin'], stdout=subprocess.PIPE)
    out, err = sp.communicate()

    if "Off" in out.decode("utf-8", errors="ignore"):
        return "SSH Disabled"

    else:
        # First we need to check if SSH is open to all users. A few ways  to tell:
        # -on 10.8 and older, systemsetup will show as on but the access_ssh groups are not present
        # -on 10.9, systemsetup will show as on and list all users in access_ssh
        # -on 10.10 and newer, systemsetup will show as on and access_ssh-disabled will be present
        # Note for 10.10 and newer - root will show up as authorized if systemsetup was used to turn
        # on SSH, and not if pref pane was used.

        sp = subprocess.Popen(['/usr/bin/dscl', '.', 'list', '/Groups'], stdout=subprocess.PIPE)
        out, err = sp.communicate()

        if "com.apple.access_ssh-disabled" in out.decode("utf-8", errors="ignore"):
            # if this group exists, all users are permitted to access SSH
            return "All users permitted"

        elif "com.apple.access_ssh" in out.decode("utf-8", errors="ignore"):
            # if this group exists, SSH is enabled but only some users are permitted
            # Get a list of users in the com.apple.access_ssh GroupMembership
            user_sp = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.access_ssh', 'GroupMembership'], stderr=subprocess.PIPE, stdout=subprocess.PIPE)
            user_out, user_err = user_sp.communicate()
            user_list = user_out.decode("utf-8", errors="ignore").split()

            return ', '.join(item for item in user_list[1:])

        else:
            # if neither SSH group exists but SSH is enabled, it was turned on with
            # systemsetup and all users are enabled.
            return "All users permitted"

def ssh_group_access_check():
    """Check for groups that have members who can log in via SSH
    using the built-in group reporting.
    Checks for explicitly added groups, both local and directory based."""

    #Check first that SSH is enabled!
    sp = subprocess.Popen(['/usr/sbin/systemsetup', '-getremotelogin'], stdout=subprocess.PIPE)
    out, err = sp.communicate()

    if "Off" in out.decode("utf-8", errors="ignore"):
        return "SSH Disabled"

    else:
        # First we need to check if SSH is open to all users. A few ways  to tell:
        # -on 10.8 and older, systemsetup will show as on but the access_ssh groups are not present
        # -on 10.9, systemsetup will show as on and list all users in access_ssh
        # -on 10.10 and newer, systemsetup will show as on and access_ssh-disabled will be present
        # Note for 10.10 and newer - root will show up as authorized if systemsetup was used to turn
        # on SSH, and not if pref pane was used.

        sp = subprocess.Popen(['/usr/bin/dscl', '.', 'list', '/Groups'], stdout=subprocess.PIPE)
        out, err = sp.communicate()

        if "com.apple.access_ssh-disabled" in out.decode("utf-8", errors="ignore"):
            # if this group exists, all users are permitted to access SSH.
            # Nothing group specific
            return ''

        elif "com.apple.access_ssh" in out.decode("utf-8", errors="ignore"):
            # Get a list of UUIDs of Nested Groups
            group_sp = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.access_ssh', 'NestedGroups'], stderr=subprocess.PIPE, stdout=subprocess.PIPE)
            group_out, group_err = group_sp.communicate()
            group_list_uuid = group_out.split()

            # Translate group UUIDs to gids
            group_list = []
            try:
                for group_uuid in group_list_uuid[1:]:
                    group_id_sp = subprocess.Popen(['/usr/bin/dsmemberutil', 'getid', '-x', group_uuid], stdout=subprocess.PIPE)
                    group_id_out, group_id_err = group_id_sp.communicate()
                    if group_id_sp.returncode == 0:
                        group_id_out_2 = int(group_id_out.decode("utf-8", errors="ignore").split()[1])
                        group_name = grp.getgrgid(group_id_out_2).gr_name
                        if group_name not in group_list:
                            group_list.append(group_name)

            except IndexError:
                pass

            return ', '.join(item for item in group_list)

        else:
            # If neither SSH group exists but SSH is enabled, it was turned on with
            # systemsetup and all users are enabled.
            # Nothing group specific
            return ''

def ard_access_check():
    """Check for local users who have ARD permissions
    First we need to check if all users are allowed. If not, we look for granular permissions
    in the directory. Thank you @frogor and @foigus for help on the directory part."""

    # First method: check if all users are permitted.
    # Thank you to @steffan for pointing out this plist key!
    plist_path = '/Library/Preferences/com.apple.RemoteManagement.plist'
    if os.path.exists(plist_path):
        plist = FoundationPlist.readPlist(plist_path)

        if plist.get('ARD_AllLocalUsers', None):
            return "All users permitted"
        else:
            # Second method - check local directory for naprivs
            sp = subprocess.Popen(['/usr/bin/dscl', '.', '-list', '/Users'], stdout=subprocess.PIPE)
            out, err = sp.communicate()

            user_list = out.decode("utf-8", errors="ignore").split()
            ard_users = []
            for user in user_list:
                if user[0] in '_':
                    continue
                else:
                    args = '/Users/' + user
                    sp = subprocess.Popen(['/usr/bin/dscl', '.', '-read', args, 'naprivs'], stderr=subprocess.PIPE, stdout=subprocess.PIPE)
                    out, err = sp.communicate()
                if out.decode("utf-8", errors="ignore") not in 'No such key':
                    ard_users.append(user)
                else:
                    pass

            remote_user_check = subprocess.Popen(['/usr/bin/dscl', '.', 'list', '/Groups'], stdout=subprocess.PIPE)
            remote_out, remote_err = remote_user_check.communicate()

            ard_user_list = []
            if "com.apple.local.ard_interact" in remote_out.decode("utf-8", errors="ignore"):
                ard_gm_check = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_interact'], stdout=subprocess.PIPE)
                ard_gm_check_out, ard_gm_check_err = ard_gm_check.communicate()

                if "GroupMembership" in ard_gm_check_out.decode("utf-8", errors="ignore"):
                    ard_user_sp = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_interact', 'GroupMembership'], stdout=subprocess.PIPE)
                    ard_user_out, ard_user_err = ard_user_sp.communicate()
                    ard_user_list = ard_user_out.decode("utf-8", errors="ignore").split()
                    ard_users.extend(ard_user_list[1:])

            if "com.apple.local.ard_admin" in remote_out.decode("utf-8", errors="ignore"):
                ard_gm_check = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_admin'], stdout=subprocess.PIPE)
                ard_gm_check_out, ard_gm_check_err = ard_gm_check.communicate()

                if "GroupMembership" in ard_gm_check_out.decode("utf-8", errors="ignore"):
                    ard_user_sp = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_admin', 'GroupMembership'], stdout=subprocess.PIPE)
                    ard_user_out, ard_user_err = ard_user_sp.communicate()
                    ard_user_list = ard_user_out.decode("utf-8", errors="ignore").split()
                    if ard_user_out not in ard_user_list:
                        ard_users.extend(ard_user_list[1:])

            if "com.apple.local.ard_manage" in remote_out.decode("utf-8", errors="ignore"):
                ard_gm_check = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_manage'], stdout=subprocess.PIPE)
                ard_gm_check_out, ard_gm_check_err = ard_gm_check.communicate()

                if "GroupMembership" in ard_gm_check_out.decode("utf-8", errors="ignore"):
                    ard_user_sp = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_manage', 'GroupMembership'], stdout=subprocess.PIPE)
                    ard_user_out, ard_user_err = ard_user_sp.decode("utf-8", errors="ignore").communicate()
                    ard_user_list = ard_user_out.split()
                    if ard_user_out not in ard_user_list:
                        ard_users.extend(ard_user_list[1:])

            return ', '.join(item for item in ard_users)
    else:
        # plist_path does not exist, which indicates that ARD is not enabled.
        return "ARD Disabled"

def ard_group_access_check():
    """Check for local users who have ARD permissions
    First we need to check if all users are allowed. If not, we look for granular permissions
    in the directory. Thank you @frogor and @foigus for help on the directory part."""

    # First method: check if all users are permitted.
    # Thank you to @steffan for pointing out this plist key!
    plist_path = '/Library/Preferences/com.apple.RemoteManagement.plist'
    if os.path.exists(plist_path):
        plist = FoundationPlist.readPlist(plist_path)

        if plist.get('ARD_AllLocalUsers', None):
            return "All users permitted"
        else:
            # Get list of groups from dscl
            remote_group_check = subprocess.Popen(['/usr/bin/dscl', '.', 'list', '/Groups'], stdout=subprocess.PIPE)
            remote_group_out, remote_group_err = remote_group_check.communicate()
            group_list = []

            #Check if ard_interact is in the group list
            if "com.apple.local.ard_interact" in remote_group_out.decode("utf-8", errors="ignore"):
                # If so read the group and check if there is a NestedGroups value
                ard_ng_check = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_interact'], stdout=subprocess.PIPE)
                ard_ng_check_out, ard_ng_check_err = ard_ng_check.communicate()

                if "NestedGroups" in ard_ng_check_out.decode("utf-8", errors="ignore"):
                    try:
                        # Get a list of UUIDs of Nested Groups
                        group_sp = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_interact', 'NestedGroups'], stdout=subprocess.PIPE)
                        group_out, group_err = group_sp.communicate()
                        group_list_uuid = group_out.split()

                        # Translate group UUIDs to gids
                        try:
                            for group_uuid in group_list_uuid[1:]:
                                group_id_sp = subprocess.Popen(['/usr/bin/dsmemberutil', 'getid', '-x', group_uuid], stdout=subprocess.PIPE)
                                group_id_out, group_id_err = group_id_sp.communicate()
                                group_name = grp.getgrgid(int(group_id_out.decode("utf-8", errors="ignore").split()[1])).gr_name
                                if group_name not in group_list:
                                    group_list.append(group_name)
                        except IndexError:
                            pass
                    except:
                        pass

            #Check if ard_admin is in the group list
            if "com.apple.local.ard_admin" in remote_group_out.decode("utf-8", errors="ignore"):
                # If so read the group and check if there is a NestedGroups value
                ard_ng_check = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_admin'], stdout=subprocess.PIPE)
                ard_ng_check_out, ard_ng_check_err = ard_ng_check.communicate()

                if "NestedGroups" in ard_ng_check_out.decode("utf-8", errors="ignore"):
                    try:
                        # Get a list of UUIDs of Nested Groups
                        group_sp = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_admin', 'NestedGroups'], stdout=subprocess.PIPE)
                        group_out, group_err = group_sp.communicate()
                        group_list_uuid = group_out.decode("utf-8", errors="ignore").split()

                        # Translate group UUIDs to gids
                        try:
                            for group_uuid in group_list_uuid[1:]:
                                group_id_sp = subprocess.Popen(['/usr/bin/dsmemberutil', 'getid', '-x', group_uuid], stdout=subprocess.PIPE)
                                group_id_out, group_id_err = group_id_sp.communicate()
                                if group_id_sp.returncode == 0:
                                    ard_group = grp.getgrgid(int(group_id_out.decode("utf-8", errors="ignore").split()[1])).gr_name
                                    group_name = grp.getgrgid(int(group_id_out.decode("utf-8", errors="ignore").split()[1])).gr_name
                                    if group_name not in group_list:
                                        group_list.append(group_name)
                        except IndexError:
                            pass
                    except:
                        pass

            #Check if ard_manage is in the group list
            if "com.apple.local.ard_manage" in remote_group_out.decode("utf-8", errors="ignore"):
                # If so read the group and check if there is a NestedGroups value
                ard_ng_check = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_manage'], stdout=subprocess.PIPE)
                ard_ng_check_out, ard_ng_check_err = ard_ng_check.communicate()

                if "NestedGroups" in ard_ng_check_out.decode("utf-8", errors="ignore"):
                    try:
                        # Get a list of UUIDs of Nested Groups
                        group_sp = subprocess.Popen(['/usr/bin/dscl', '.', 'read', '/Groups/com.apple.local.ard_manage', 'NestedGroups'], stdout=subprocess.PIPE)
                        group_out, group_err = group_sp.communicate()
                        group_list_uuid = group_out.decode("utf-8", errors="ignore").split()

                        # Translate group UUIDs to gids
                        try:
                            for group_uuid in group_list_uuid[1:]:
                                group_id_sp = subprocess.Popen(['/usr/bin/dsmemberutil', 'getid', '-x', group_uuid], stdout=subprocess.PIPE)
                                group_id_out, group_id_err = group_id_sp.communicate()
                                if group_id_sp.returncode == 0:
                                    group_name = grp.getgrgid(int(group_id_out.decode("utf-8", errors="ignore").split()[1])).gr_name
                                    if group_name not in group_list:
                                        group_list.append(group_name)
                        except IndexError:
                            pass
                    except:
                        pass

            return ', '.join(item for item in group_list)

#            return group_list
    else:
        # plist_path does not exist, which indicates that ARD is not enabled.
        return "ARD Disabled"

def firmware_pw_check():
    """Checks to see if a firmware password is set.
    The command firmwarepassword appeared in 10.10, so we use nvram for older versions.
    Thank you @steffan for this check."""
    # Firmware passwords not supported on Apple Silicon - return No if we are running it

    if "arm64" in os.uname()[3].lower():
        return "Not Supported"

    if float(os.uname()[2][0:2]) >= 14:
        try:
            sp = subprocess.Popen(['/usr/sbin/firmwarepasswd', '-check'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, err = sp.communicate()

            if "machine is not supported." in err.decode("utf-8", errors="ignore"):
                return "Not Supported"
            else:
                firmwarepw = out.decode("utf-8", errors="ignore").split()[2]
        except OSError as e:
            # firmwarepasswd command not found at the path we specified
            # so set the data to blank and print a warning.
            print ("Error: firmwarepasswd binary not found or accessible.")
            firmwarepw = ""

    else:
        sp = subprocess.Popen(['/usr/sbin/nvram', 'security-mode'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        mode_out, mode_err = sp.communicate()

        if "none" in mode_out.decode("utf-8", errors="ignore") or "Error getting variable" in mode_err.decode("utf-8", errors="ignore"):
            firmwarepw = "No"
        else:
            firmwarepw = "Yes"

    return firmwarepw

def firewall_enable_check():


    # If less than macOS 15 (Darwin 24), use legacy method to get firewall state
    if getDarwinVersion() < 24:

        """Checks to see if firewall is by calling the preference domain.
        Doing it this way because we want to check if it's enabled via profile"""

        return CFPreferencesCopyAppValue('globalstate', 'com.apple.alf')

    else:
        # Use new method to get firewall state
        sp = subprocess.Popen(['/usr/libexec/ApplicationFirewall/socketfilterfw', '--getglobalstate'], stdout=subprocess.PIPE)
        out, err = sp.communicate()
        if "State = 1" in out.decode("utf-8", errors="ignore"):
            return 1
        else:
            return 0

def skel_state_check():
    """Checks to see if Secure Kernel Extension Loading ("SKEL") is enabled or disabled.
    Only supported with macOS High Sierra (10.13 / 17) and up."""

    if float(os.uname()[2][0:2]) >= 17:
        sp = subprocess.Popen(['/usr/sbin/spctl', 'kext-consent', 'status'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = sp.communicate()

        if "ENABLED" in out.decode("utf-8", errors="ignore"):
            return 1
        else:
            return 0
    else:
        return 1 # if the OS is < 10.13, KEXT loading is open by default.

def root_enabled_check():
    """Checks to see if the root user is enabled or disabled."""
    sp = subprocess.Popen(['/usr/bin/dscl', '-plist', '.', '-read', '/Users/root/'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = sp.communicate()

    root_plist = FoundationPlist.readPlistFromString(out)

    try:
        if len(root_plist['dsAttrTypeStandard:Password']) > 1:
            # several *s in output means password is set and account is enabled
            return 1
        else:
            # a single * means the password is set but account is disabled
            return 0
    except KeyError:
        # root pw has never been set, so it is disabled
        return 0

def get_filevault_status():
    """ FileVault boot drive encrypted checks. """

    fv_info = {'filevault_status':0}
    cmd = ['/usr/bin/fdesetup', 'status']
    proc = subprocess.Popen(cmd, shell=False, bufsize=-1,
                            stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    (output, unused_error) = proc.communicate()
            
    for fv_line in output.decode("utf-8", errors="ignore").split('\n'):
        if 'FileVault is On.' in fv_line:
            fv_info['filevault_status'] = 1
    
    # If FileVault is encrypted, get FileVault users
    if fv_info['filevault_status'] == 1:

        cmd = ['/usr/bin/fdesetup', 'list']
        proc = subprocess.Popen(cmd, shell=False, bufsize=-1,
                                stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (output, unused_error) = proc.communicate()

        fv_users = []

        for fv_user in output.decode("utf-8", errors="ignore").split('\n'):
            fv_users.append(fv_user.split(',')[0])

        del fv_users[-1]

        fv_info['filevault_users'] = ', '.join(fv_users)
    else:
        fv_info['filevault_users'] = ""

    return fv_info

def get_console_session_state():
    # https://stackoverflow.com/questions/11505255/osx-check-if-the-screen-is-locked

    # Even, unlocked
    # Odd, locked

    # 0 = unlocked
    # 1 = locked

    # 2 = unused
    # 3 = locked, at login window

    # 4 = unlocked, screen saver active
    # 5 = locked, screen saver active

    # 6 = unlocked, display off
    # 7 = locked, display off

    screen_lock_state = ""

    try:
        cmd = ['/usr/sbin/ioreg', '-n', 'Root', '-d1', '-a']
        proc = subprocess.Popen(cmd, shell=False, bufsize=-1, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (output, unused_error) = proc.communicate()

        plist = FoundationPlist.readPlistFromString(output)

        console_lock_state = plist["IOConsoleLocked"]
        screen_lock_state = int(plist["IOConsoleLocked"]) # Set our default result to return if all else fails

        try:
            # If console locked and root is user and login not done, then assume we're locked at the login screen
            if console_lock_state and plist["IOConsoleUsers"][0]['kCGSSessionUserNameKey'] == "root" and plist["IOConsoleUsers"][0]['kCGSessionLoginDoneKey'] is False:
                return 3 # 3 = locked, at login window, return this value and don't check the rest
        except:
            pass

        # Check if screen saver is running
        try:
            cmd = ['/usr/bin/pgrep', 'ScreenSaverEngine']
            proc = subprocess.Popen(cmd, shell=False, bufsize=-1, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            (output, unused_error) = proc.communicate()
            screen_saver_process = output.decode("utf-8", errors="ignore")

            if screen_saver_process == "":
                screen_saver_active = 0
            else:
                screen_saver_active = 1
        except:
            screen_saver_active = ""


        # Check if display is powered off
        try:
            # The old 'ioreg -w 0 -c IODisplayWrangler -r IODisplayWrangler' way of checking doesn't work on Apple Silion Macs
            cmd = ['/usr/sbin/system_profiler', 'SPDisplaysDataType']
            proc = subprocess.Popen(cmd, shell=False, bufsize=-1, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            (output, unused_error) = proc.communicate()
            display_sys_profile = output.decode("utf-8", errors="ignore")

            if "Display Asleep: Yes" in display_sys_profile:
                display_off = 1
            else:
                display_off = 0
        except:
            display_off = ""

        # Screen/console lock logic
        if console_lock_state is False and screen_saver_active == 1:
            screen_lock_state = 4 # unlocked, screen saver active
        elif console_lock_state and screen_saver_active == 1:
            screen_lock_state = 5 # locked, screen saver active

        elif console_lock_state is False and display_off == 1:
            screen_lock_state = 6 # unlocked, display off
        elif console_lock_state and display_off == 1:
            screen_lock_state = 7 # locked, display off

    except:
        return ""

    return screen_lock_state

def getDarwinVersion():
    """Returns the Darwin version."""
    darwin_version_tuple = platform.release().split('.')
    return int(darwin_version_tuple[0])

def _safe_run(cmd):
    try:
        sp = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = sp.communicate()
        return out.decode("utf-8", errors="ignore"), err.decode("utf-8", errors="ignore"), sp.returncode
    except Exception:
        return "", "", 1

def _list_system_extensions():
    out, err, rc = _safe_run(['/usr/bin/systemextensionsctl', 'list'])
    # Some macOS versions emit valid output but return a non-zero exit code.
    # Always return whatever output we received to avoid false negatives.
    return out

def _list_launchctl():
    out, err, rc = _safe_run(['/bin/launchctl', 'list'])
    if rc != 0:
        return ""
    return out

def _list_launchd_plists():
    paths = []
    try:
        for d in ['/Library/LaunchDaemons', '/Library/LaunchAgents']:
            if os.path.isdir(d):
                for name in os.listdir(d):
                    if name.endswith('.plist'):
                        paths.append(os.path.join(d, name))
    except Exception:
        pass
    return paths

def _path_exists_any(paths):
    for p in paths:
        if os.path.exists(p):
            return True
    return False

def _pgrep(pattern: str) -> bool:
    """Return True if pgrep finds a matching process name/args."""
    try:
        sp = subprocess.Popen(['/usr/bin/pgrep', '-fl', pattern], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = sp.communicate()
        return sp.returncode == 0 and bool(out.decode('utf-8', errors='ignore').strip())
    except Exception:
        return False

def detect_edr_vendor():
    """Detect EDR presence/vendor/active from client-only fresh signals.
    Returns (present:int, vendor:str, active:int).
    """
    system_ext = _list_system_extensions()
    launchctl_list = _list_launchctl()
    launchd_plists = _list_launchd_plists()
    process_list, _err, _rc = _safe_run(['/bin/ps', 'aux'])

    # Special-case detection for Mosyle Security to avoid confusing it with Mosyle MDM
    def detect_mosyle_security(proc_text: str = ''):
        # Only treat Mosyle Security as present/active when the detection process is running
        if proc_text and ('com.mosyle.macos.security.detection' in proc_text):
            return 1, 1
        return 0, 0

    # Prefer explicit Mosyle Security detection and return early if found
    try:
        mos_present, mos_active = detect_mosyle_security(process_list)
        if mos_present:
            return 1, 'Mosyle Security', mos_active
    except Exception:
        pass

    vendor_patterns = {
        'Bitdefender': [
            'bitdefender', 'epsecurity', 'bdldaemon', 'endpoint security for mac', 'com.bitdefender', 'com.epsecurity'
        ],
        'Malwarebytes/ThreatDown': [
            'com.malwarebytes.', 'malwarebytes', 'threatdown'
        ],
        # Intentionally omit generic 'com.mosyle' to avoid misidentifying Mosyle MDM as Security
        'SentinelOne': [
            'sentinelone', 'sentinelctl', 'sentineld', 'com.sentinelone', 'sentinel-agent.bundle'
        ],
        'CrowdStrike': [
            'crowdstrike', 'falcon', 'com.crowdstrike.falcon.agent', '/applications/falcon.app'
        ],
        'Microsoft Defender': [
            'mdatp', 'microsoft defender', 'com.microsoft.wdav', '/library/application support/microsoft/defender'
        ],
        'VMware Carbon Black': [
            'carbon black', 'vmware carbonblack', 'com.vmware.carbonblack', 'com.carbonblack', 'cbcloud'
        ],
        'Sophos': [
            'sophos', 'com.sophos'
        ],
        'Jamf Protect': [
            'jamf protect', 'jamfprotect', 'com.jamf.protect'
        ],
        'Trellix/McAfee': [
            'trellix', 'mcafee', 'com.mcafee', 'com.trellix'
        ],
        'Symantec/Broadcom': [
            'symantec', 'broadcom', 'com.symantec', 'com.broadcom'
        ],
        'Trend Micro': [
            'trend micro', 'com.trendmicro'
        ],
        'Cylance': [
            'cylance', 'com.cylance'
        ],
        'Cybereason': [
            'cybereason', 'com.cybereason'
        ],
        'Palo Alto Cortex XDR': [
            'cortex xdr', 'palo alto', 'com.paloaltonetworks'
        ],
        'Cisco Secure Endpoint': [
            'cisco secure endpoint', 'cisco amp', 'com.cisco.amp', 'com.cisco.secureendpoint'
        ],
        'ESET': [
            ' com.eset.', '\ncom.eset.', '/library/application support/eset', '/library/launchdaemons/com.eset.'
        ],
        'Kaspersky': [
            'kaspersky', 'com.kaspersky'
        ],
        'Elastic': [
            'elastic endpoint', 'co.elastic.endpoint'
        ],
        'Fortinet': [
            'fortiedr', 'forticlient', 'com.fortinet'
        ],
        'Webroot': [
            'webroot', 'com.webroot'
        ],
        'Acronis': [
            'acronis', 'com.acronis'
        ],
        'Huntress': [
            'huntress', 'com.huntress'
        ],
        'Uptycs': [
            'uptycs', 'com.uptycs'
        ],
        'LimaCharlie': [
            'limacharlie', 'refraction point', 'com.refractionpoint'
        ],
        'F-Secure/WithSecure': [
            'f-secure', 'withsecure', 'com.f-secure', 'com.withsecure'
        ],
        'Check Point': [
            'com.checkpoint'
        ],
        'Vipre': [
            'vipre', 'com.vipre'
        ],
        'Kandji EDR': [
            'kandji edr', 'kandji endpoint', 'com.kandji'
        ],
    }

    # System Extension identifiers known per vendor (lowercased). For these vendors, require
    # systemextensionsctl to show the vendor extension as present/activated.
    vendor_system_ext_hints = {
        'CrowdStrike': ['com.crowdstrike.falcon.agent'],
        'Mosyle Security': ['com.mosyle.macos.security.detection'],
        'SentinelOne': ['com.sentinelone.network-monitoring'],
        'Bitdefender': ['com.bitdefender.cst.net.dci.dci-network-extension', 'com.bitdefender.agentui.sp'],
        'Malwarebytes/ThreatDown': ['com.malwarebytes.mbam.rtprotection'],
        'Avast': ['com.avast.antivirus.systemextension']
    }

    evidence_text = '\n'.join([
        system_ext or '',
        launchctl_list or '',
        '\n'.join(launchd_plists) or '',
        process_list or '',
    ]).lower()

    detected_vendor = ''
    detected_present = 0
    detected_active = 0

    # Prefer direct system extension presence when available
    lower_system_ext = (system_ext or '').lower()
    for vendor, hints in vendor_system_ext_hints.items():
        if any(h in lower_system_ext for h in hints):
            detected_vendor = vendor
            detected_present = 1
            break

    # Fallback to generic evidence patterns when no system extension presence detected
    if not detected_present:
        for vendor, patterns in vendor_patterns.items():
            for pat in patterns:
                if pat in evidence_text:
                    # Special gate for Malwarebytes: only treat as EDR when RT + engine are truly running
                    if vendor == 'Malwarebytes/ThreatDown' and not is_malwarebytes_edr_enabled(launchctl_list, process_list):
                        continue
                    detected_vendor = vendor
                    detected_present = 1
                    break
            if detected_present:
                break

    # Harden Malwarebytes/ThreatDown detection: require ES system extension or loaded RT daemon
    def is_malwarebytes_edr_enabled(launchctl_text: str, proc_text: str) -> bool:
        l = (launchctl_text or '').lower()
        # Require ALL: launchd label with PID, RT process, and engine sys ext process (paid)
        has_loaded_label = False
        if 'com.malwarebytes.mbam.rtprotection.daemon' in l:
            for line in l.splitlines()[1:]:
                parts = line.split()
                if parts and parts[0].isdigit() and 'com.malwarebytes.mbam.rtprotection.daemon' in line:
                    has_loaded_label = True
                    break
        has_rt_process = _pgrep('com.malwarebytes.mbam.rtprotection.daemon') or _pgrep('RTProtectionDaemon')
        has_engine_process = _pgrep('com.malwarebytes.mbam.engine.sys.ext')
        return bool(has_loaded_label and has_rt_process and has_engine_process)

    if detected_vendor == 'Malwarebytes/ThreatDown':
        if not is_malwarebytes_edr_enabled(launchctl_list, process_list):
            # Consider this non-EDR (free/on-demand) → clear detection
            detected_vendor = ''
            detected_present = 0
            detected_active = 0

    if detected_present:
        # Determine active: prefer strong runtime signals
        lower_launchctl = (launchctl_list or '').lower()

        vendor_label_hints = {
            'Bitdefender': ['com.epsecurity', 'com.bitdefender'],
            'Malwarebytes/ThreatDown': ['com.malwarebytes'],
            'Mosyle Security': ['com.mosyle.macos.security'],
            'SentinelOne': ['com.sentinelone.sentineld', 'sentinel'],
            'CrowdStrike': ['com.crowdstrike.falcon.agent'],
            'Microsoft Defender': ['com.microsoft.wdav'],
            'VMware Carbon Black': ['com.vmware.carbonblack', 'com.carbonblack'],
            'Sophos': ['com.sophos'],
            'Jamf Protect': ['com.jamf.protect'],
            'Trellix/McAfee': ['com.mcafee', 'com.trellix'],
            'Symantec/Broadcom': ['com.symantec', 'com.broadcom'],
            'Trend Micro': ['com.trendmicro'],
            'Cylance': ['com.cylance'],
            'Cybereason': ['com.cybereason'],
            'Palo Alto Cortex XDR': ['com.paloaltonetworks'],
            'Cisco Secure Endpoint': ['com.cisco.amp', 'com.cisco.secureendpoint'],
            'ESET': ['com.eset'],
            'Kaspersky': ['com.kaspersky'],
            'Elastic': ['co.elastic.endpoint'],
            'Fortinet': ['com.fortinet'],
            'Webroot': ['com.webroot'],
            'Acronis': ['com.acronis'],
            'Huntress': ['com.huntress'],
            'Uptycs': ['com.uptycs'],
            'LimaCharlie': ['com.refractionpoint'],
            'F-Secure/WithSecure': ['com.f-secure', 'com.withsecure'],
            'Check Point': ['com.checkpoint'],
            'Vipre': ['com.vipre'],
            'Kandji EDR': ['com.kandji'],
            'Avast': ['com.avast']
        }

        # vendor_system_ext_hints defined above

        def launchd_has_running_label(hints):
            if not lower_launchctl:
                return False
            for line in lower_launchctl.splitlines()[1:]:
                parts = line.split()
                if not parts:
                    continue
                pid_is_num = parts[0].isdigit()
                line_has_hint = any(hint in line for hint in hints)
                if pid_is_num and line_has_hint:
                    return True
            return False

        # Strict activation policy: if vendor has a known System Extension identifier, require it to be "activated".
        ext_hints = [h.lower() for h in vendor_system_ext_hints.get(detected_vendor, [])]
        ext_activated_ok = False
        if ext_hints:
            ext_activated_ok = ('activated' in lower_system_ext) and any(h in lower_system_ext for h in ext_hints)

        # Determine active per vendor
        if detected_vendor == 'Malwarebytes/ThreatDown':
            # Require both RT+engine signals and the system extension activated when known
            detected_active = 1 if (is_malwarebytes_edr_enabled(launchctl_list, process_list) and (ext_activated_ok or not ext_hints)) else 0
        elif ext_hints:
            # Vendors with known system extensions: require extension to be activated
            detected_active = 1 if ext_activated_ok else 0
        else:
            # Fallback for vendors without known ext ids: use previous signals
            active_signals = []
            ext_vendor_hints = vendor_label_hints.get(detected_vendor, [])
            active_signals.append(launchd_has_running_label(ext_vendor_hints))
            if detected_vendor == 'Bitdefender':
                active_signals.append('bdldaemon' in evidence_text)
                active_signals.append('com.epsecurity' in evidence_text)
            elif detected_vendor == 'Mosyle Security':
                active_signals.append('com.mosyle.macos.security' in evidence_text)
            elif detected_vendor == 'SentinelOne':
                active_signals.append('sentineld' in evidence_text or 'sentinelctl' in evidence_text)
                active_signals.append('com.sentinelone' in evidence_text)
            elif detected_vendor == 'CrowdStrike':
                active_signals.append('falcon' in evidence_text and 'agent' in evidence_text)
                active_signals.append('com.crowdstrike.falcon.agent' in evidence_text)
            elif detected_vendor == 'Microsoft Defender':
                active_signals.append('/usr/local/bin/mdatp' in evidence_text)
                active_signals.append('com.microsoft.wdav' in evidence_text)
            elif detected_vendor == 'VMware Carbon Black':
                active_signals.append('com.vmware.carbonblack' in evidence_text or 'com.carbonblack' in evidence_text)
            elif detected_vendor == 'Sophos':
                active_signals.append('com.sophos' in evidence_text)
            elif detected_vendor == 'Jamf Protect':
                active_signals.append('com.jamf.protect' in evidence_text)
            elif detected_vendor == 'Trellix/McAfee':
                active_signals.append('com.mcafee' in evidence_text or 'com.trellix' in evidence_text)
            elif detected_vendor == 'Symantec/Broadcom':
                active_signals.append('com.symantec' in evidence_text or 'com.broadcom' in evidence_text)
            elif detected_vendor == 'Trend Micro':
                active_signals.append('com.trendmicro' in evidence_text)
            elif detected_vendor == 'Cylance':
                active_signals.append('com.cylance' in evidence_text)
            elif detected_vendor == 'Cybereason':
                active_signals.append('com.cybereason' in evidence_text)
            elif detected_vendor == 'Palo Alto Cortex XDR':
                active_signals.append('com.paloaltonetworks' in evidence_text)
            elif detected_vendor == 'Cisco Secure Endpoint':
                active_signals.append('com.cisco.amp' in evidence_text or 'com.cisco.secureendpoint' in evidence_text)
            elif detected_vendor == 'ESET':
                active_signals.append('com.eset' in evidence_text)
            elif detected_vendor == 'Kaspersky':
                active_signals.append('com.kaspersky' in evidence_text)
            elif detected_vendor == 'Elastic':
                active_signals.append('co.elastic.endpoint' in evidence_text)
            elif detected_vendor == 'Fortinet':
                active_signals.append('com.fortinet' in evidence_text)
            elif detected_vendor == 'Webroot':
                active_signals.append('com.webroot' in evidence_text)
            elif detected_vendor == 'Acronis':
                active_signals.append('com.acronis' in evidence_text)
            elif detected_vendor == 'Huntress':
                active_signals.append('com.huntress' in evidence_text)
            elif detected_vendor == 'Uptycs':
                active_signals.append('com.uptycs' in evidence_text)
            elif detected_vendor == 'LimaCharlie':
                active_signals.append('com.refractionpoint' in evidence_text)
            elif detected_vendor == 'F-Secure/WithSecure':
                active_signals.append('com.f-secure' in evidence_text or 'com.withsecure' in evidence_text)
            elif detected_vendor == 'Check Point':
                active_signals.append('com.checkpoint' in evidence_text)
            elif detected_vendor == 'Vipre':
                active_signals.append('com.vipre' in evidence_text)
            elif detected_vendor == 'Kandji EDR':
                active_signals.append('com.kandji' in evidence_text and 'endpoint' in evidence_text)
            elif detected_vendor == 'Avast':
                active_signals.append('com.avast' in evidence_text)
            detected_active = 1 if any(active_signals) else 0

    # Extra presence fallback: known install paths (do not mark active)
    if not detected_present:
        path_map = {
            'Bitdefender': [
                '/Applications/Endpoint Security for Mac.app',
                '/Library/Bitdefender',
                '/Library/LaunchDaemons/com.bitdefender.agent.plist',
                '/Library/LaunchDaemons/com.epsecurity.'
            ],
            # Intentionally omit Malwarebytes path fallback to avoid free edition false positives
            # Removed Mosyle Security app-path fallback to avoid false presence
            'SentinelOne': [
                '/Library/Sentinel',
                '/Library/LaunchDaemons/com.sentinelone.sentineld.plist',
                '/Library/SystemExtensions/com.sentinelone.sentinelsystemextension.systemextension'
            ],
            'CrowdStrike': [
                '/Applications/Falcon.app',
                '/Library/LaunchDaemons/com.crowdstrike.falcon.Agent.plist'
            ],
            'Microsoft Defender': [
                '/usr/local/bin/mdatp',
                '/Library/LaunchDaemons/com.microsoft.wdav.epsext.plist',
                '/Library/Application Support/Microsoft/Defender'
            ],
            'VMware Carbon Black': [
                '/Library/Application Support/VMware/CarbonBlack',
                '/Library/LaunchDaemons/com.vmware.carbonblack.',
                '/Library/LaunchDaemons/com.carbonblack.'
            ],
            'Sophos': [
                '/Library/Application Support/Sophos',
                '/Library/LaunchDaemons/com.sophos.'
            ],
            'Jamf Protect': [
                '/Library/Application Support/JamfProtect',
                '/Library/LaunchDaemons/com.jamf.protect.'
            ],
            'Trellix/McAfee': [
                '/Library/McAfee',
                '/Library/Application Support/McAfee',
                '/Library/LaunchDaemons/com.mcafee.'
            ],
            'Symantec/Broadcom': [
                '/Library/Application Support/Symantec',
                '/Library/LaunchDaemons/com.symantec.'
            ],
            'Trend Micro': [
                '/Library/Application Support/TrendMicro',
                '/Library/LaunchDaemons/com.trendmicro.'
            ],
            'Cylance': [
                '/Library/Application Support/Cylance',
                '/Library/LaunchDaemons/com.cylance.'
            ],
            'Cybereason': [
                '/Library/Application Support/Cybereason',
                '/Library/LaunchDaemons/com.cybereason.'
            ],
            'Palo Alto Cortex XDR': [
                '/Library/Application Support/PaloAltoNetworks',
                '/Library/LaunchDaemons/com.paloaltonetworks.'
            ],
            'Cisco Secure Endpoint': [
                '/Library/Application Support/Cisco/AMP',
                '/Library/LaunchDaemons/com.cisco.amp.'
            ],
            'ESET': [
                '/Library/Application Support/ESET',
                '/Library/LaunchDaemons/com.eset.'
            ],
            'Kaspersky': [
                '/Library/Application Support/Kaspersky Lab',
                '/Library/LaunchDaemons/com.kaspersky.'
            ],
            'Elastic': [
                '/Library/Application Support/Elastic/Endpoint',
                '/Library/LaunchDaemons/co.elastic.endpoint.'
            ],
            'Fortinet': [
                '/Library/Application Support/Fortinet',
                '/Library/LaunchDaemons/com.fortinet.'
            ],
            'Webroot': [
                '/Library/Application Support/Webroot',
                '/Library/LaunchDaemons/com.webroot.'
            ],
            'Acronis': [
                '/Library/Application Support/Acronis',
                '/Library/LaunchDaemons/com.acronis.'
            ],
            'Huntress': [
                '/Library/Application Support/Huntress',
                '/Library/LaunchDaemons/com.huntress.'
            ],
            'Uptycs': [
                '/Library/Application Support/Uptycs',
                '/Library/LaunchDaemons/com.uptycs.'
            ],
            'LimaCharlie': [
                '/Library/Application Support/RefractionPOINT',
                '/Library/LaunchDaemons/com.refractionpoint.'
            ],
            'F-Secure/WithSecure': [
                '/Library/Application Support/F-Secure',
                '/Library/LaunchDaemons/com.f-secure.',
                '/Library/LaunchDaemons/com.withsecure.'
            ],
            'Check Point': [
                '/Library/Application Support/Checkpoint',
                '/Library/LaunchDaemons/com.checkpoint.'
            ],
            'Vipre': [
                '/Library/Application Support/Vipre',
                '/Library/LaunchDaemons/com.vipre.'
            ],
            'Kandji EDR': [
                '/Library/Application Support/Kandji',
                '/Library/LaunchDaemons/com.kandji.'
            ],
        }
        for vendor, paths in path_map.items():
            exists = _path_exists_any([p for p in paths if not p.endswith('.')]) or any(
                any(plist_path.startswith(p) for plist_path in launchd_plists) for p in paths if p.endswith('.')
            )
            if exists:
                detected_vendor = vendor
                detected_present = 1
                detected_active = 0
                break

    return detected_present, detected_vendor, detected_active

def main():
    """main"""

    # Create an empty directory object to hold results from check methods, then run.
    result = {}
    result.update({'gatekeeper': gatekeeper_check()})
    result.update({'sip': sip_check()})
    result.update({'ssh_users': ssh_user_access_check()})
    result.update({'ssh_groups': ssh_group_access_check()})
    result.update({'ard_users': ard_access_check()})
    result.update({'ard_groups': ard_group_access_check()})
    result.update({'firmwarepw': firmware_pw_check()})
    result.update({'firewall_state': firewall_enable_check()})
    result.update({'skel_state': skel_state_check()})
    result.update({'root_user': root_enabled_check()})
    if t2_chip_check():
        result.update({'as_security_mode': "SECURITYMODE_UNSUPPORTED"})
        result.update({'as_third_party_kexts': "UNSUPPORTED"})
        result.update({'as_user_mdm_control': "UNSUPPORTED"})
        result.update({'as_dep_mdm_control': "UNSUPPORTED"})
        result.update({'t2_secureboot': t2_secureboot_check()})
        result.update({'t2_externalboot': t2_externalboot_check()})
    elif "arm" in os.uname()[3].lower():

        sp = subprocess.Popen(['/usr/bin/bputil', '--display-policy'], stdout=subprocess.PIPE)
        out, err = sp.communicate()
        out_value = out.decode("utf-8", errors="ignore")

        sp = subprocess.Popen(['/usr/libexec/mdmclient', 'QuerySecurityInfo'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = sp.communicate()
        out_mdmclient = out.decode("utf-8", errors="ignore")

        result.update({'as_security_mode': as_security_mode_check(out_value)})
        result.update({'as_third_party_kexts': as_third_party_kexts(out_value)})
        result.update({'as_user_mdm_control': as_user_mdm_control(out_value)})
        result.update({'as_dep_mdm_control': as_dep_mdm_control(out_value)})
        result.update({'t2_secureboot': as_secureboot_check(out_mdmclient)})
        result.update({'t2_externalboot': as_externalboot_check(out_mdmclient)})
        result.update({'firmwarepw': as_recovery_lock_check(out_mdmclient)}) # This overwrites the "Unsupported" value from before
    else:
        result.update({'as_security_mode': "SECURITYMODE_UNSUPPORTED"})
        result.update({'as_third_party_kexts': "UNSUPPORTED"})
        result.update({'as_user_mdm_control': "UNSUPPORTED"})
        result.update({'as_dep_mdm_control': "UNSUPPORTED"})
        result.update({'t2_secureboot': "SECUREBOOT_UNSUPPORTED"})
        result.update({'t2_externalboot': "EXTERNALBOOT_UNSUPPORTED"})
    result.update({'activation_lock': activation_lock_check()})

    console_state = get_console_session_state()
    if console_state != "":
        result.update({'console_session_locked': console_state})

    if os.path.isfile("/var/db/.AppleSetupDone"):
        result.update({'apple_setup_timestamp':str(int(os.path.getmtime("/var/db/.AppleSetupDone")))})

    result.update(get_filevault_status())

    # EDR presence/vendor/active (client evidence only)
    try:
        edr_present, edr_vendor, edr_active = detect_edr_vendor()
        result.update({'edr_present': int(edr_present)})
        result.update({'edr_active': int(edr_active)})
        # Always write vendor; clear to empty string when not detected to avoid stale values
        result.update({'edr_vendor': edr_vendor if edr_vendor else ''})
    except Exception:
        # On failure, still write explicit non-EDR values
        result.update({'edr_present': 0, 'edr_active': 0, 'edr_vendor': ''})

    # Write results of checks to cache file
    cachedir = '%s/cache' % os.path.dirname(os.path.realpath(__file__))
    output_plist = os.path.join(cachedir, 'security.plist')
    try:
        os.makedirs(cachedir, exist_ok=True)
    except Exception:
        pass
    FoundationPlist.writePlist(result, output_plist)

if __name__ == "__main__":
    main()
