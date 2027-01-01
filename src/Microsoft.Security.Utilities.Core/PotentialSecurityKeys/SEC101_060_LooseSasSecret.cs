// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
using System;
using System.Collections.Generic;

namespace Microsoft.Security.Utilities
{
    public class LooseSasSecret : RegexPattern
    {
        public LooseSasSecret()
        {
            Id = "SEC101/060";
            Name = nameof(LooseSasSecret);
            Label = "a loose SAS HMAC";
            DetectionMetadata = DetectionMetadata.HighEntropy | DetectionMetadata.MediumConfidence;
            Pattern = @$"(?i)(?:^|[?;&])(?:dsas_secret|sig)=(?P<refine>[0-9a-z\/+%]{{43,129}}(?:=|%3d))";
            Signatures = new HashSet<string>(new[] { "sig=", "dsas_secret=" });
        }

        public override Version CreatedVersion => Releases.Version_01_04_24;

        // HttpUtility.UrlEncode(new string('/', 43));
        private const string FortyThreeBase64EncodedSlashes = "%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f%2f";

        public override IEnumerable<string> GenerateTruePositiveExamples()
        {
            yield return $"dsas_secret={WellKnownRegexPatterns.RandomBase64(43)}=";
            yield return $"sig={WellKnownRegexPatterns.RandomBase64(43)}%3d";
            yield return $"DSAS_SECRET={WellKnownRegexPatterns.RandomBase64(43)}=";
            yield return $"https://example.invalid/item?Dsas_SecRet={WellKnownRegexPatterns.RandomBase64(43)}=";
            yield return $"https://example.invalid/item?SIG={WellKnownRegexPatterns.RandomBase64(43)}%3D";

            // A pathological example where the base64 encoded signature comprises nothing
            // but forward slashes or plus signs. This extremely unlikely case accounts for
            // the upper bound of 129 characters in the pattern.
            yield return @$"dsas_secret={FortyThreeBase64EncodedSlashes}%3D";
        }

        public override IEnumerable<string> GenerateFalsePositiveExamples()
        {
            yield return $"dsas_secret={WellKnownRegexPatterns.RandomBase64(43)}";
            yield return $"sig={WellKnownRegexPatterns.RandomBase64(43)}";

            // No trailing padding.
            yield return @$"dsas_secret={FortyThreeBase64EncodedSlashes}";

            // Exceeds length limit in regex.
            yield return @$"dsas_secret={FortyThreeBase64EncodedSlashes}%2f%3D";
        }
    }
}