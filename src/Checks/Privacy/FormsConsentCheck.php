<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Privacy;

use DOMElement;
use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Detecta formularios que coletam dados pessoais (e-mail, CPF, telefone etc.)
 * sem aviso de privacidade ou texto de consentimento proximo.
 */
final class FormsConsentCheck extends AbstractCheck
{
    /** @var array<string, string> */
    private const PERSONAL_FIELD_PATTERNS = [
        'e-mail' => '/\b(e-?mail|correio)\b/i',
        'CPF/CNPJ' => '/\b(cpf|cnpj|documento|doc_number)\b/i',
        'telefone' => '/\b(telefone|celular|whatsapp|fone|phone|mobile|tel)\b/i',
        'RG' => '/\b(rg|identidade)\b/i',
        'data de nascimento' => '/\b(nascimento|birthdate|birth_date|dob|dt_nasc)\b/i',
        'endereço' => '/\b(endere[cç]o|logradouro|cep|address|zipcode)\b/i',
    ];

    private const CONSENT_TEXT_PATTERN = '/(pol[ií]tica\s+de\s+privacidade|aviso\s+de\s+privacidade|privacidade|lgpd|consentimento|concordo|autorizo|tratamento\s+de\s+dados|dados\s+pessoais|privacy\s+policy|i\s+agree|consent)/iu';

    public function id(): string
    {
        return 'forms_consent';
    }

    public function category(): string
    {
        return 'privacy';
    }

    public function title(): string
    {
        return 'Aviso de Privacidade/Consentimento em Formulários';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'Coletar dados pessoais (como e-mail, CPF ou telefone) sem informar a finalidade ou referenciar a política de privacidade no ponto de coleta viola o dever de informação prévia da LGPD (Art. 8º e Art. 9º).';

        $forms = $context->xpath()->query('//form');
        if ($forms === false || $forms->length === 0) {
            return $this->ok(
                CheckResult::SEVERITY_HIGH,
                'Nenhum formulário coletando dados pessoais foi identificado nesta página.',
                $why,
                'Sempre que adicionar formulários de cadastro, contato ou newsletter, inclua aviso de finalidade e link para a Política de Privacidade junto ao botão de envio.'
            );
        }

        $personalFormsCount = 0;
        $formsWithoutConsent = [];

        foreach ($forms as $index => $form) {
            if (!$form instanceof DOMElement) {
                continue;
            }

            // Ignora formularios puramente de busca (role="search" ou classe search sem campos pessoais).
            $detectedFields = $this->detectPersonalFields($form, $context);
            if ($detectedFields === []) {
                continue;
            }

            $personalFormsCount++;

            if (!$this->hasNearbyConsentOrPrivacyNotice($form, $context)) {
                $formsWithoutConsent[] = [
                    'form_index' => $index + 1,
                    'fields' => $detectedFields,
                ];
            }
        }

        if ($personalFormsCount === 0) {
            return $this->ok(
                CheckResult::SEVERITY_HIGH,
                sprintf('%d formulário(s) analisado(s), nenhum coleta dados pessoais sensíveis/de contato.', $forms->length),
                $why,
                'Ao coletar dados pessoais em formulários, exiba aviso de privacidade e finalidade próximo aos campos.'
            );
        }

        if ($formsWithoutConsent === []) {
            return $this->ok(
                CheckResult::SEVERITY_HIGH,
                sprintf(
                    '%d formulário(s) com coleta de dados pessoais verificado(s); todos apresentam aviso de privacidade/consentimento próximo.',
                    $personalFormsCount
                ),
                $why,
                'Evite caixas de consentimento pré-marcadas (opt-in passivo) e registre a evidência do consentimento no back-end.'
            );
        }

        $allMissingFields = [];
        foreach ($formsWithoutConsent as $item) {
            foreach ($item['fields'] as $fieldLabel) {
                $allMissingFields[] = $fieldLabel;
            }
        }
        $uniqueFields = array_values(array_unique($allMissingFields));

        return $this->fail(
            CheckResult::SEVERITY_HIGH,
            sprintf(
                '%d de %d formulário(s) coletam dados pessoais (%s) sem texto de consentimento ou aviso de privacidade próximo.',
                count($formsWithoutConsent),
                $personalFormsCount,
                implode(', ', $uniqueFields)
            ),
            $why,
            'Adicione imediatamente acima do botão de envio um aviso claro sobre a finalidade do uso dos dados, link para a Política de Privacidade e, quando a base legal for consentimento, checkbox não pré-marcado.',
            ['forms_without_consent' => $formsWithoutConsent]
        );
    }

    /**
     * @return list<string>
     */
    private function detectPersonalFields(DOMElement $form, ScanContext $context): array
    {
        $fields = $context->xpath()->query('.//input | .//textarea | .//select', $form);
        if ($fields === false) {
            return [];
        }

        $detected = [];
        foreach ($fields as $field) {
            if (!$field instanceof DOMElement) {
                continue;
            }

            $type = strtolower(trim($field->getAttribute('type')));
            if (in_array($type, ['hidden', 'submit', 'button', 'reset', 'image', 'search', 'checkbox', 'radio'], true)) {
                continue;
            }

            if ($type === 'email') {
                $detected['e-mail'] = true;
            } elseif ($type === 'tel') {
                $detected['telefone'] = true;
            }

            $descriptors = implode(' ', [
                $field->getAttribute('name'),
                $field->getAttribute('id'),
                $field->getAttribute('placeholder'),
                $field->getAttribute('aria-label'),
                $field->getAttribute('autocomplete'),
                $this->findLabelText($form, $field, $context),
            ]);

            foreach (self::PERSONAL_FIELD_PATTERNS as $label => $pattern) {
                if (preg_match($pattern, $descriptors) === 1) {
                    $detected[$label] = true;
                }
            }
        }

        return array_keys($detected);
    }

    private function findLabelText(DOMElement $form, DOMElement $field, ScanContext $context): string
    {
        $id = trim($field->getAttribute('id'));
        if ($id !== '' && preg_match('/^[a-zA-Z0-9_:-]+$/', $id) === 1) {
            $labels = $context->xpath()->query('.//label[@for="' . $id . '"]', $form);
            if ($labels !== false && $labels->length > 0) {
                return (string) $labels->item(0)?->textContent;
            }
        }

        $parent = $field->parentNode;
        if ($parent instanceof DOMElement && strtolower($parent->tagName) === 'label') {
            return (string) $parent->textContent;
        }

        return '';
    }

    private function hasNearbyConsentOrPrivacyNotice(DOMElement $form, ScanContext $context): bool
    {
        // 1. Texto dentro do proprio formulario.
        $formText = (string) $form->textContent;
        if (preg_match(self::CONSENT_TEXT_PATTERN, $formText) === 1) {
            return true;
        }

        // 2. Link de privacidade dentro do formulario.
        $links = $context->xpath()->query('.//a[@href]', $form);
        if ($links !== false) {
            foreach ($links as $link) {
                if (!$link instanceof DOMElement) {
                    continue;
                }
                $hrefAndText = $link->getAttribute('href') . ' ' . $link->textContent;
                if (preg_match(self::CONSENT_TEXT_PATTERN, $hrefAndText) === 1) {
                    return true;
                }
            }
        }

        // 3. Irmao imediatamente seguinte ao formulario (padrao comum de nota legal curta abaixo do form).
        // Ignora landmarks estruturais da pagina (footer, nav, header, aside) para evitar falsos positivos.
        $sibling = $form->nextSibling;
        $steps = 0;
        while ($sibling !== null && $steps < 2) {
            if ($sibling instanceof DOMElement) {
                $tag = strtolower($sibling->tagName);
                $idClass = strtolower($sibling->getAttribute('id') . ' ' . $sibling->getAttribute('class'));
                if (
                    in_array($tag, ['footer', 'header', 'nav', 'aside', 'main', 'form'], true)
                    || str_contains($idClass, 'footer')
                    || str_contains($idClass, 'rodape')
                ) {
                    break;
                }

                $steps++;
                $siblingText = trim((string) $sibling->textContent);
                if (
                    $siblingText !== ''
                    && mb_strlen($siblingText, 'UTF-8') <= 400
                    && preg_match(self::CONSENT_TEXT_PATTERN, $siblingText) === 1
                ) {
                    return true;
                }
            }
            $sibling = $sibling->nextSibling;
        }

        return false;
    }
}
