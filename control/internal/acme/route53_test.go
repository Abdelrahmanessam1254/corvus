package acme

import "testing"

const (
	testAWSKeyID  = "AKIAZ3EXAMPLEKEY0001"
	testAWSSecret = "q8Vh2Lr9TzX4mWb7Kc1Nf6Ys3Pd0Ge5Ju2Ia8Ho+"
)

// Only the stored settings are used: AWS_* variables that the default config reads
// (a private hosted zone, TTL, retries) are reset.
func TestRoute53IgnoresEnvironment(t *testing.T) {
	t.Setenv("AWS_PRIVATE_ZONE", "true")
	t.Setenv("AWS_TTL", "5")
	t.Setenv("AWS_MAX_RETRIES", "50")
	t.Setenv("AWS_WAIT_FOR_RECORD_SETS_CHANGED", "false")
	t.Setenv("AWS_HOSTED_ZONE_ID", "ZENV")
	t.Setenv("AWS_ASSUME_ROLE_ARN", "arn:aws:iam::123456789012:role/env")
	cfg, err := route53Config(map[string]string{"aws_access_key_id": testAWSKeyID, "aws_secret_access_key": testAWSSecret})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PrivateZone || cfg.TTL != 10 || cfg.MaxRetries != 5 || !cfg.WaitForRecordSetsChanged || cfg.HostedZoneID != "" || cfg.AssumeRoleArn != "" ||
		cfg.Region != "us-east-1" || cfg.PropagationTimeout < MinPropagation {
		t.Fatalf("%+v", cfg)
	}
}
