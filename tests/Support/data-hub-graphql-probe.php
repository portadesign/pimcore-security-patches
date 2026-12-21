<?php

declare(strict_types=1);

require $argv[1];

$scenario = $argv[2];

if (str_starts_with($scenario, 'load:')) {
    echo json_encode(['loaded' => class_exists(substr($scenario, 5))], JSON_THROW_ON_ERROR);

    exit(0);
}

if ('object-fields' === $scenario) {
    $type = (new \ReflectionClass(\Pimcore\Bundle\DataHubBundle\GraphQL\DataObjectType\PimcoreObjectType::class))->newInstanceWithoutConstructor();
    $type->name = 'object_probe';
    $type->config = ['name' => 'object_probe', 'fields' => ['id' => ['type' => \GraphQL\Type\Definition\Type::id()]]];

    echo json_encode([
        'first' => array_keys($type->getFields()),
        'second' => array_keys($type->getFields()),
        'found' => $type->findField('id')?->name,
    ], JSON_THROW_ON_ERROR);

    exit(0);
}

fwrite(STDERR, 'Unknown scenario ' . $scenario);

exit(2);
