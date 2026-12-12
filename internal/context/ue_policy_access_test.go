package context

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

func TestUEPolicyAssociationAccessDomain(t *testing.T) {
	c := &PCFContext{}
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi: "imsi-001010000000001", ServingNfId: "amf-one",
		ServingPlmn: &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
		AccessType:  models.AccessType_3_GPP_ACCESS,
	}
	first := c.NewUEPolicyAssociation(req, "0")
	otherAccess := req
	otherAccess.AccessType = models.AccessType_NON_3_GPP_ACCESS
	same := c.NewUEPolicyAssociation(otherAccess, "0")
	require.Same(t, first, same)
	require.True(t, first.MatchesRequest(otherAccess))
	first.MergeAccessType(otherAccess.AccessType)
	require.Empty(t, first.PolicyAssociation().Request.AccessType)

	otherPLMN := req
	otherPLMN.ServingPlmn = &models.PlmnIdNid{Mcc: "002", Mnc: "02"}
	second := c.NewUEPolicyAssociation(otherPLMN, "0")
	require.NotSame(t, first, second)
}
