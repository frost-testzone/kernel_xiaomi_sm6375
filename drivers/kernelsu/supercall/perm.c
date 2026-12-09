bool only_manager(void)
{
	return is_manager();
}

bool only_root(void)
{
	return current_uid().val == 0;
}

bool require_load_policy_perm(void)
{
	if (!only_root())
		return false;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	const struct task_security_struct *tsec = selinux_cred(current_cred());
#else
	const struct cred_security_struct *tsec = selinux_cred(current_cred());
#endif
	if (!tsec)
		return false;

	return ksu_avc_has_perm_compat(tsec->sid, SECINITSID_SECURITY, SECCLASS_SECURITY,
				       SECURITY__LOAD_POLICY, NULL) == 0;
}

bool manager_or_root(void)
{
	return current_uid().val == 0 || is_manager();
}

bool always_allow(void)
{
	return true;
}

bool allowed_for_su(void)
{
	return is_manager() || ksu_is_allow_uid_for_current(current_uid().val);

}
