package com.techStack.authSys.tour.services;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.WriterException;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.openhtmltopdf.pdfboxout.PdfRendererBuilder;
import com.techStack.authSys.payment.config.CompanyPaymentDetails;
import com.techStack.authSys.payment.config.CompanyProfile;
import com.techStack.authSys.tour.dto.pdf.QuotePdfData;
import lombok.extern.slf4j.Slf4j;
import org.jsoup.Jsoup;
import org.jsoup.helper.W3CDom;
import org.jsoup.nodes.Document;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Service;
import org.springframework.util.StreamUtils;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Base64;

@Slf4j
@Service
public class QuotePdfService {

    private final TemplateEngine templateEngine;
    private final CompanyPaymentDetails payment;
    private final CompanyProfile profile;

    @Value("classpath:static/images/kivana-logo.png")
    private Resource logoResource;

    public QuotePdfService(TemplateEngine templateEngine,
                           CompanyPaymentDetails payment,
                           CompanyProfile profile) {
        this.templateEngine = templateEngine;
        this.payment = payment;
        this.profile = profile;
    }

    /**
     * Renders a branded quote document as PDF bytes.
     * Takes only plain data, touches no lazy entities, safe outside a transaction.
     */
    public byte[] generate(QuotePdfData data) {
        try {
            Context ctx = new Context();
            ctx.setVariable("q", data);
            ctx.setVariable("logoBase64", loadLogoAsBase64());
            ctx.setVariable("qrCodeBase64", generateQrCode(data.verificationUrl()));

            // Payment details: server config only, never hardcoded.
            ctx.setVariable("mpesaPaybill", payment.mpesaPaybill());
            ctx.setVariable("mpesaAccount", payment.mpesaAccount());
            ctx.setVariable("bankName", payment.bankName());
            ctx.setVariable("bankAccountNumber", payment.bankAccountNumber());
            ctx.setVariable("bankAccountName", payment.bankAccountName());
            ctx.setVariable("bankBranch", payment.bankBranch());
            ctx.setVariable("bankSwift", payment.bankSwift());

            // Company header (the layout reads these three).
            ctx.setVariable("companyAddress", profile.address());
            ctx.setVariable("companyPhone", profile.phone());
            ctx.setVariable("kraPin", profile.kraPin());

            String html = templateEngine.process("pdf/quotation/safari-quotation", ctx);

            Document jsoupDoc = Jsoup.parse(html);
            jsoupDoc.outputSettings().syntax(Document.OutputSettings.Syntax.xml);

            ByteArrayOutputStream os = new ByteArrayOutputStream();
            PdfRendererBuilder builder = new PdfRendererBuilder();
            builder.useFastMode();
            builder.withW3cDocument(new W3CDom().fromJsoup(jsoupDoc), null);
            builder.toStream(os);
            builder.run();

            return os.toByteArray();
        } catch (Exception e) {
            log.error("Failed to generate quote PDF for quote {}: {}", data.quoteId(), e.getMessage(), e);
            throw new RuntimeException("Quote PDF generation failed", e);
        }
    }

    private String loadLogoAsBase64() {
        try {
            if (logoResource == null || !logoResource.exists()) {
                log.warn("Quote PDF logo not found on classpath; using text fallback");
                return null;
            }
            try (InputStream in = logoResource.getInputStream()) {
                return Base64.getEncoder().encodeToString(StreamUtils.copyToByteArray(in));
            }
        } catch (IOException e) {
            log.warn("Could not read quote PDF logo: {}", e.getMessage());
            return null;
        }
    }

    private String generateQrCode(String content) throws WriterException, IOException {
        BitMatrix matrix = new QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 200, 200);
        ByteArrayOutputStream os = new ByteArrayOutputStream();
        MatrixToImageWriter.writeToStream(matrix, "PNG", os);
        return Base64.getEncoder().encodeToString(os.toByteArray());
    }
}