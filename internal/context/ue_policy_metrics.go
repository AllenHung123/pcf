package context

// CountUEPolicyAssociations returns the number of live UE policy associations.
// Associations that were deleted and only wait for AMF unsubscribe
// compensation (UEPolicyCleanupPool) are not counted. It is evaluated when the
// free5gc_pcf_business_ue_policy_associations gauge is scraped.
func (c *PCFContext) CountUEPolicyAssociations() int {
	count := 0
	c.UEPolicyAssociationPool.Range(func(_, _ any) bool {
		count++
		return true
	})
	return count
}
