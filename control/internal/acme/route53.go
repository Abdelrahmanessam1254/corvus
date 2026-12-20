package acme

import (
	"errors"
	"regexp"
	"strings"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns/route53"
)

// Amazon Route 53 with an IAM access key, optionally assuming a role (the role is
// assumed when a certificate is ordered, not when the credentials are saved). The keys
// are those of an AWS credentials file, so NPM's route53 credentials ([default] with
// aws_access_key_id and aws_secret_access_key) work unchanged. The stored key is always
// used: Corvus never falls back to the host's instance role or AWS_* variables. (The AWS
// SDK, which lego sets up, still reads general settings such as AWS_ENDPOINT_URL_* or
// AWS_CA_BUNDLE from the container's environment, which only the operator sets.)

var (
	awsAccessKeyID = regexp.MustCompile(`^AKIA[A-Z0-9]{12,124}$`)
	awsRegion      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)
	awsHostedZone  = regexp.MustCompile(`^Z[A-Z0-9]{1,32}$`)
	awsRoleARN     = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/.+`)
)

// AWS's documentation examples (also in NPM's template); rejected like PlaceholderToken.
const (
	awsExampleKeyID  = "AKIAIOSFODNN7EXAMPLE"
	awsExampleSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

var route53Entry = Provider{ID: "route53", Name: "Amazon Route 53",
	Template: tmpl("# AWS IAM access key (see the docs for the minimum policy)",
		"aws_access_key_id=", "aws_secret_access_key=TOKEN",
		"# optional: aws_region=us-east-1, aws_hosted_zone_id=Z..., aws_role_arn=arn:aws:iam::123456789012:role/x, aws_external_id="),
	oneOf:    [][]string{{"aws_access_key_id", "aws_secret_access_key"}},
	optional: []string{"aws_region", "aws_hosted_zone_id", "aws_role_arn", "aws_external_id"},
	check:    checkRoute53,
	build: func(v map[string]string) (challenge.Provider, error) {
		cfg, err := route53Config(v)
		if err != nil {
			return nil, err
		}
		return route53.NewDNSProviderConfig(cfg)
	},
}

// route53Config returns the lego configuration for the credentials.
func route53Config(v map[string]string) (*route53.Config, error) {
	if err := checkRoute53(v); err != nil {
		return nil, err
	}
	cfg := route53.NewDefaultConfig()
	cfg.AccessKeyID, cfg.SecretAccessKey, cfg.SessionToken = v["aws_access_key_id"], v["aws_secret_access_key"], ""
	cfg.Region = v["aws_region"]
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	cfg.HostedZoneID = strings.TrimPrefix(v["aws_hosted_zone_id"], "/hostedzone/")
	cfg.AssumeRoleArn, cfg.ExternalID = v["aws_role_arn"], v["aws_external_id"]
	// lego's defaults, not AWS_* variables (a private hosted zone would be looked for instead)
	cfg.PrivateZone, cfg.TTL, cfg.MaxRetries, cfg.WaitForRecordSetsChanged = false, 10, 5, true
	atLeast(&cfg.PropagationTimeout)
	return cfg, nil
}

func checkRoute53(v map[string]string) error {
	id, secret := v["aws_access_key_id"], v["aws_secret_access_key"]
	switch {
	case id == awsExampleKeyID:
		return errors.New("replace the example value of aws_access_key_id with your Amazon Route 53 credentials")
	case secret == awsExampleSecret:
		return errors.New("replace the example value of aws_secret_access_key with your Amazon Route 53 credentials")
	case strings.HasPrefix(id, "ASIA"):
		return errors.New("aws_access_key_id is a temporary key (ASIA…) that expires; use an IAM user's access key (AKIA…), with aws_role_arn to assume a role")
	case !awsAccessKeyID.MatchString(id):
		return errors.New("aws_access_key_id is not an IAM access key ID (AKIA… in capital letters and digits)")
	case len(secret) < 40 || strings.ContainsAny(secret, " \t\r\n"):
		return errors.New("aws_secret_access_key is not an AWS secret access key (40 characters)")
	case v["aws_region"] != "" && !awsRegion.MatchString(v["aws_region"]):
		return errors.New("aws_region is not an AWS region, such as us-east-1")
	case v["aws_hosted_zone_id"] != "" && !awsHostedZone.MatchString(strings.TrimPrefix(v["aws_hosted_zone_id"], "/hostedzone/")):
		return errors.New("aws_hosted_zone_id is not a Route 53 hosted zone ID (Z…)")
	case v["aws_role_arn"] != "" && !awsRoleARN.MatchString(v["aws_role_arn"]):
		return errors.New("aws_role_arn is not an IAM role ARN (arn:aws:iam::123456789012:role/name)")
	case v["aws_external_id"] != "" && v["aws_role_arn"] == "":
		return errors.New("aws_external_id is only used with aws_role_arn")
	}
	return nil
}
