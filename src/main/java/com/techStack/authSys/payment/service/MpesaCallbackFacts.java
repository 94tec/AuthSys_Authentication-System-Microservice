package com.techStack.authSys.payment.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.math.BigDecimal;
import java.util.regex.Pattern;

/**
 * Fields pulled from a raw Daraja callback. Daraja callbacks are NOT signed, so these are
 * UNTRUSTED hints: they say which payment to check and give cross-check values, but money
 * is only settled after Daraja itself confirms the outcome via STK Query.
 */
public record MpesaCallbackFacts(
        String checkoutRequestId,
        String merchantRequestId,
        Integer resultCode,
        String resultDesc,
        BigDecimal amount,
        String receipt,
        String phone
) {

    private static final Pattern RECEIPT = Pattern.compile("^[A-Z0-9]{10}$");

    /** Returns null if the payload is not a recognisable STK callback. */
    public static MpesaCallbackFacts parse(ObjectMapper mapper, String raw) {
        try {
            JsonNode cb = mapper.readTree(raw).path("Body").path("stkCallback");
            if (cb.isMissingNode() || cb.isNull()) return null;

            BigDecimal amount = null;
            String receipt = null;
            String phone = null;

            for (JsonNode item : cb.path("CallbackMetadata").path("Item")) {
                String name = item.path("Name").asText("");
                JsonNode value = item.path("Value");
                switch (name) {
                    case "Amount" -> amount = value.isNumber() ? value.decimalValue() : decimal(value.asText(null));
                    case "MpesaReceiptNumber" -> {
                        String r = value.asText(null);
                        receipt = r != null && RECEIPT.matcher(r).matches() ? r : null;
                    }
                    case "PhoneNumber" -> phone = value.asText(null);
                    default -> { }
                }
            }

            return new MpesaCallbackFacts(
                    text(cb, "CheckoutRequestID"),
                    text(cb, "MerchantRequestID"),
                    cb.hasNonNull("ResultCode") ? cb.get("ResultCode").asInt() : null,
                    text(cb, "ResultDesc"),
                    amount, receipt, phone);
        } catch (Exception e) {
            return null;
        }
    }

    private static String text(JsonNode node, String field) {
        return node.hasNonNull(field) ? node.get(field).asText() : null;
    }

    private static BigDecimal decimal(String s) {
        try {
            return s == null ? null : new BigDecimal(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}